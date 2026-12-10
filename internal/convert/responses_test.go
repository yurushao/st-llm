package convert

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"stllm/internal/core"
)

func TestResponsesToChatRequest(t *testing.T) {
	cases := []struct {
		name    string
		in      string
		history string // JSON array, optional
		want    string // expected chat body; "" when an error is expected
		errPart string
		param   string
	}{
		{name: "string input with instructions and sampling",
			in:   `{"model":"m","instructions":"be brief","input":"hi","max_output_tokens":64,"temperature":0.2,"top_p":0.9,"user":"u1","stream":true,"store":false,"truncation":"auto","include":["x"]}`,
			want: `{"model":"m","messages":[{"role":"system","content":"be brief"},{"role":"user","content":"hi"}],"max_tokens":64,"temperature":0.2,"top_p":0.9,"user":"u1","stream":true}`},
		{name: "item list with tool round trip and reasoning dropped",
			in: `{"model":"m","input":[
				{"role":"developer","content":"rules"},
				{"type":"message","role":"user","content":[{"type":"input_text","text":"weather?"},{"type":"input_text","text":"in Beijing"}]},
				{"type":"reasoning","id":"rs_1","summary":[{"type":"summary_text","text":"think"}],"encrypted_content":"xx"},
				{"type":"message","role":"assistant","content":[{"type":"output_text","text":"checking","annotations":[]}]},
				{"type":"function_call","id":"fc_1","call_id":"call_1","name":"get_weather","arguments":"{\"city\":\"北京\"}"},
				{"type":"function_call","call_id":"call_2","name":"get_time","arguments":""},
				{"type":"function_call_output","call_id":"call_1","output":"sunny"},
				{"type":"function_call_output","call_id":"call_2","output":[{"type":"input_text","text":"noon"}]}],
				"tools":[{"type":"function","name":"get_weather","description":"d","parameters":{"type":"object"},"strict":true},{"type":"function","name":"get_time","parameters":null,"strict":null}],
				"tool_choice":{"type":"function","name":"get_weather"},"parallel_tool_calls":false}`,
			want: `{"model":"m","messages":[
				{"role":"system","content":"rules"},
				{"role":"user","content":"weather?\nin Beijing"},
				{"role":"assistant","content":"checking","tool_calls":[
					{"id":"call_1","type":"function","function":{"name":"get_weather","arguments":"{\"city\":\"北京\"}"}},
					{"id":"call_2","type":"function","function":{"name":"get_time","arguments":"{}"}}]},
				{"role":"tool","tool_call_id":"call_1","content":"sunny"},
				{"role":"tool","tool_call_id":"call_2","content":"noon"}],
				"tools":[{"type":"function","function":{"name":"get_weather","description":"d","parameters":{"type":"object"},"strict":true}},{"type":"function","function":{"name":"get_time"}}],
				"tool_choice":{"type":"function","function":{"name":"get_weather"}},"parallel_tool_calls":false}`},
		{name: "function_call without preceding assistant text",
			in:   `{"model":"m","input":[{"role":"user","content":"x"},{"type":"function_call","call_id":"c","name":"f","arguments":"{}"},{"type":"function_call_output","call_id":"c","output":"1"}]}`,
			want: `{"model":"m","messages":[{"role":"user","content":"x"},{"role":"assistant","content":null,"tool_calls":[{"id":"c","type":"function","function":{"name":"f","arguments":"{}"}}]},{"role":"tool","tool_call_id":"c","content":"1"}]}`},
		{name: "image and file parts stay an array",
			in:   `{"model":"m","input":[{"role":"user","content":[{"type":"input_text","text":"what"},{"type":"input_image","image_url":"https://x/y.png","detail":"low"},{"type":"input_file","file_data":"data:application/pdf;base64,AA","filename":"a.pdf"}]}]}`,
			want: `{"model":"m","messages":[{"role":"user","content":[{"type":"text","text":"what"},{"type":"image_url","image_url":{"url":"https://x/y.png","detail":"low"}},{"type":"file","file":{"file_data":"data:application/pdf;base64,AA","filename":"a.pdf"}}]}]}`},
		{name: "history is prepended",
			in:      `{"model":"m","input":"and then?"}`,
			history: `[{"type":"message","role":"user","content":[{"type":"input_text","text":"first"}]},{"id":"msg_1","type":"message","status":"completed","role":"assistant","content":[{"type":"output_text","text":"answer","annotations":[]}]}]`,
			want:    `{"model":"m","messages":[{"role":"user","content":"first"},{"role":"assistant","content":"answer"},{"role":"user","content":"and then?"}]}`},
		{name: "text.format json_schema, reasoning effort, metadata",
			in:   `{"model":"m","input":"x","text":{"format":{"type":"json_schema","name":"out","schema":{"type":"object"},"strict":true},"verbosity":"low"},"reasoning":{"effort":"high","summary":"auto"},"metadata":{"k":"v"}}`,
			want: `{"model":"m","messages":[{"role":"user","content":"x"}],"response_format":{"type":"json_schema","json_schema":{"name":"out","schema":{"type":"object"},"strict":true}},"reasoning_effort":"high","metadata":{"k":"v"}}`},
		{name: "text.format json_object",
			in:   `{"model":"m","input":"x","text":{"format":{"type":"json_object"}}}`,
			want: `{"model":"m","messages":[{"role":"user","content":"x"}],"response_format":{"type":"json_object"}}`},
		{name: "allowed_tools filters the tool list",
			in:   `{"model":"m","input":"x","tools":[{"type":"function","name":"a"},{"type":"function","name":"b"}],"tool_choice":{"type":"allowed_tools","mode":"required","tools":[{"type":"function","name":"b"}]}}`,
			want: `{"model":"m","messages":[{"role":"user","content":"x"}],"tools":[{"type":"function","function":{"name":"b"}}],"tool_choice":"required"}`},
		{name: "tool_choice string", in: `{"model":"m","input":"x","tools":[{"type":"function","name":"a"}],"tool_choice":"none"}`,
			want: `{"model":"m","messages":[{"role":"user","content":"x"}],"tools":[{"type":"function","function":{"name":"a"}}],"tool_choice":"none"}`},

		{name: "hosted tool rejected", in: `{"model":"m","input":"x","tools":[{"type":"web_search_preview"}]}`, errPart: "web_search_preview", param: "tools[0].type"},
		{name: "custom tool rejected", in: `{"model":"m","input":"x","tools":[{"type":"custom","name":"apply_patch"}]}`, errPart: "custom", param: "tools[0].type"},
		{name: "hosted tool_choice rejected", in: `{"model":"m","input":"x","tool_choice":{"type":"file_search"}}`, errPart: "file_search", param: "tool_choice.type"},
		{name: "forced tool without tools", in: `{"model":"m","input":"x","tool_choice":"required"}`, errPart: "tools", param: "tool_choice"},
		{name: "unknown item type", in: `{"model":"m","input":[{"type":"computer_call","call_id":"c"}]}`, errPart: "computer_call", param: "input[0].type"},
		{name: "item_reference", in: `{"model":"m","input":[{"type":"item_reference","id":"msg_1"}]}`, errPart: "item_reference", param: "input[0]"},
		{name: "image by file id", in: `{"model":"m","input":[{"role":"user","content":[{"type":"input_image","file_id":"file-1"}]}]}`, errPart: "file_id", param: "input[0].content[0]"},
		{name: "background", in: `{"model":"m","input":"x","background":true}`, errPart: "background", param: "background"},
		{name: "conversation", in: `{"model":"m","input":"x","conversation":"conv_1"}`, errPart: "conversation", param: "conversation"},
		{name: "missing input", in: `{"model":"m"}`, errPart: "required", param: "input"},
		{name: "bad input type", in: `{"model":"m","input":5}`, errPart: "string or an array", param: "input"},
		{name: "bad max_output_tokens", in: `{"model":"m","input":"x","max_output_tokens":"many"}`, errPart: "positive integer", param: "max_output_tokens"},
		{name: "bad role", in: `{"model":"m","input":[{"role":"tool","content":"x"}]}`, errPart: "role", param: "input[0].role"},
		{name: "function_call_output without call_id", in: `{"model":"m","input":[{"type":"function_call_output","output":"x"}]}`, errPart: "call_id", param: "input[0].call_id"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			body := obj(t, tc.in)
			before := string(toJSON(body))
			var history []any
			if tc.history != "" {
				history = asSlice(obj(t, `{"h":`+tc.history+`}`)["h"])
			}
			out, err := ResponsesToChatRequest(body, history)
			if after := string(toJSON(body)); after != before {
				t.Fatalf("input mutated:\n%s\n%s", before, after)
			}
			if tc.want == "" {
				var re *ResponsesError
				if !errors.As(err, &re) {
					t.Fatalf("want ResponsesError, got %v (%s)", err, toJSON(out))
				}
				if !strings.Contains(re.Message, tc.errPart) || re.Param != tc.param {
					t.Errorf("error = %q param %q; want contains %q param %q", re.Message, re.Param, tc.errPart, tc.param)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			jsonEq(t, tc.want, toJSON(out))
			// What the bridge produces must be acceptable to the Anthropic translator as well.
			if _, err := OpenAIToAnthropicRequest(out, 1024); err != nil {
				t.Errorf("bridged request rejected by OpenAIToAnthropicRequest: %v", err)
			}
		})
	}
}

// stripIDs replaces generated ids so objects can be compared structurally.
func stripIDs(v any) any {
	switch t := v.(type) {
	case map[string]any:
		for k, e := range t {
			if s, ok := e.(string); ok && (k == "id" || k == "item_id") {
				for _, p := range []string{"resp_", "msg_", "fc_", "rs_"} {
					if strings.HasPrefix(s, p) {
						t[k] = p + "X"
					}
				}
				continue
			}
			stripIDs(e)
		}
	case []any:
		for _, e := range t {
			stripIDs(e)
		}
	}
	return v
}

func TestChatToResponses(t *testing.T) {
	usage := core.Usage{PromptTokens: 50, CompletionTokens: 20, CacheReadTokens: 32, ReasoningTokens: 8}
	wantUsage := `{"input_tokens":50,"input_tokens_details":{"cached_tokens":32},"output_tokens":20,"output_tokens_details":{"reasoning_tokens":8},"total_tokens":70}`
	cases := []struct {
		name, chat, req      string
		wantStatus           string
		wantIncomplete       string
		wantOutput, wantEcho string
	}{
		{name: "text with reasoning",
			chat:       `{"id":"chatcmpl-1","model":"up","choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"答案是 4","reasoning_content":"先算"}}]}`,
			req:        `{"model":"pub","input":"x","instructions":"sys","temperature":0.5,"max_output_tokens":99,"metadata":{"a":"b"},"user":"u"}`,
			wantStatus: "completed", wantIncomplete: `null`,
			wantOutput: `[{"id":"rs_X","type":"reasoning","summary":[{"type":"summary_text","text":"先算"}]},
				{"id":"msg_X","type":"message","status":"completed","role":"assistant","content":[{"type":"output_text","text":"答案是 4","annotations":[],"logprobs":[]}]}]`,
			wantEcho: `{"instructions":"sys","temperature":0.5,"max_output_tokens":99,"metadata":{"a":"b"},"user":"u","tool_choice":"auto","tools":[],"parallel_tool_calls":true,"truncation":"disabled","text":{"format":{"type":"text"}},"store":true,"model":"pub","object":"response","error":null,"background":false,"previous_response_id":null,"top_p":null}`},
		{name: "tool calls",
			chat:       `{"choices":[{"finish_reason":"tool_calls","message":{"role":"assistant","content":null,"tool_calls":[{"id":"call_A","type":"function","function":{"name":"get_weather","arguments":"{\"city\":\"北京\"}"}},{"type":"function","function":{"name":"t2","arguments":{"a":1}}}]}}]}`,
			req:        `{"model":"pub","input":"x","tools":[{"type":"function","name":"get_weather"}],"tool_choice":"required","parallel_tool_calls":false}`,
			wantStatus: "completed", wantIncomplete: `null`,
			wantOutput: `[{"id":"fc_X","type":"function_call","status":"completed","call_id":"call_A","name":"get_weather","arguments":"{\"city\":\"北京\"}"},
				{"id":"fc_X","type":"function_call","status":"completed","call_id":"CALLID","name":"t2","arguments":"{\"a\":1}"}]`,
			wantEcho: `{"tool_choice":"required","tools":[{"type":"function","name":"get_weather"}],"parallel_tool_calls":false}`},
		{name: "length is incomplete",
			chat:       `{"choices":[{"finish_reason":"length","message":{"role":"assistant","content":"cut"}}]}`,
			req:        `{"model":"pub","input":"x"}`,
			wantStatus: "incomplete", wantIncomplete: `{"reason":"max_output_tokens"}`,
			wantOutput: `[{"id":"msg_X","type":"message","status":"incomplete","role":"assistant","content":[{"type":"output_text","text":"cut","annotations":[],"logprobs":[]}]}]`},
		{name: "content filter and refusal",
			chat:       `{"choices":[{"finish_reason":"content_filter","message":{"role":"assistant","content":"","refusal":"no"}}]}`,
			req:        `{"model":"pub","input":"x"}`,
			wantStatus: "incomplete", wantIncomplete: `{"reason":"content_filter"}`,
			wantOutput: `[{"id":"msg_X","type":"message","status":"incomplete","role":"assistant","content":[{"type":"refusal","refusal":"no"}]}]`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rc := &ResponsesContext{CreatedAt: 1700000000, Model: "pub", Request: obj(t, tc.req), Store: true}
			out, err := ChatToResponses([]byte(tc.chat), rc, usage)
			if err != nil {
				t.Fatal(err)
			}
			raw := toJSON(out)
			if !strings.HasPrefix(str(out["id"]), "resp_") || str(out["id"]) != rc.ID {
				t.Errorf("id = %v", out["id"])
			}
			m := obj(t, string(raw))
			if str(m["status"]) != tc.wantStatus {
				t.Errorf("status = %v", m["status"])
			}
			jsonEq(t, tc.wantIncomplete, toJSON(m["incomplete_details"]))
			jsonEq(t, wantUsage, toJSON(m["usage"]))
			for _, it := range asSlice(m["output"]) {
				if im := asMap(it); strings.HasPrefix(str(im["call_id"]), "call_") && str(im["call_id"]) != "call_A" {
					im["call_id"] = "CALLID" // generated for a tool call the upstream sent without id
				}
			}
			jsonEq(t, tc.wantOutput, toJSON(stripIDs(m["output"])))
			for k, v := range obj(t, firstNonEmptyStr(tc.wantEcho, `{}`)) {
				jsonEq(t, string(toJSON(v)), toJSON(m[k]))
			}
			if n, _ := toInt(m["created_at"]); n != 1700000000 {
				t.Errorf("created_at = %v", m["created_at"])
			}
			if got := ResponsesOutputText(raw); tc.name == "text with reasoning" && got != "答案是 4" {
				t.Errorf("ResponsesOutputText = %q", got)
			}
			if u, ok := UsageFromResponses(raw); !ok || u != (core.Usage{PromptTokens: 50, CompletionTokens: 20, CacheReadTokens: 32, ReasoningTokens: 8}) {
				t.Errorf("UsageFromResponses = %+v %v", u, ok)
			}
		})
	}
	for _, bad := range []string{``, `[]`, `{"choices":[]}`, `{"error":{"message":"x"}}`} {
		if _, err := ChatToResponses([]byte(bad), &ResponsesContext{Request: map[string]any{}}, usage); err == nil {
			t.Errorf("ChatToResponses(%q) should fail", bad)
		}
	}
}

func firstNonEmptyStr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

type respAgg struct {
	types     []string
	text      string
	reasoning string
	args      map[string]string // item_id -> streamed arguments
	final     map[string]any
	finalType string
}

// aggResponses replays a Responses event stream and checks its structural invariants.
func aggResponses(t *testing.T, events []core.StreamEvent) respAgg {
	t.Helper()
	a := respAgg{args: map[string]string{}}
	open := map[string]bool{} // item ids announced and not yet done
	for i, ev := range events {
		m := obj(t, string(ev.Data))
		typ := str(m["type"])
		if typ != ev.Event {
			t.Errorf("event %d: SSE event %q != type %q", i, ev.Event, typ)
		}
		if n, ok := toInt(m["sequence_number"]); !ok || n != int64(i) {
			t.Errorf("event %d (%s): sequence_number = %v", i, typ, m["sequence_number"])
		}
		a.types = append(a.types, typ)
		switch typ {
		case "response.output_item.added":
			open[str(asMap(m["item"])["id"])] = true
		case "response.output_item.done":
			id := str(asMap(m["item"])["id"])
			if !open[id] {
				t.Errorf("event %d: output_item.done for unannounced item %s", i, id)
			}
			delete(open, id)
		case "response.output_text.delta":
			if !open[str(m["item_id"])] {
				t.Errorf("event %d: delta for item that is not open", i)
			}
			if _, ok := m["logprobs"].([]any); !ok {
				t.Errorf("event %d: output_text.delta without logprobs array", i)
			}
			a.text += str(m["delta"])
		case "response.reasoning_summary_text.delta":
			a.reasoning += str(m["delta"])
		case "response.function_call_arguments.delta":
			if !open[str(m["item_id"])] {
				t.Errorf("event %d: arguments delta for item that is not open", i)
			}
			a.args[str(m["item_id"])] += str(m["delta"])
		case "response.function_call_arguments.done":
			if got := a.args[str(m["item_id"])]; got != str(m["arguments"]) && !(got == "" && str(m["arguments"]) == "{}") {
				t.Errorf("event %d: arguments.done %q != streamed %q", i, m["arguments"], got)
			}
		case "response.completed", "response.incomplete", "response.failed":
			a.final, a.finalType = asMap(m["response"]), typ
			if i != len(events)-1 {
				t.Errorf("terminal event %s is not last", typ)
			}
		}
	}
	if a.finalType != "response.failed" && len(open) != 0 && a.finalType != "" && str(asMap(a.final["incomplete_details"])["reason"]) != "content_filter" {
		t.Errorf("items left open: %v", open)
	}
	return a
}

func TestChatToResponsesStream(t *testing.T) {
	req := obj(t, `{"model":"pub","input":"x","stream":true}`)
	t.Run("reasoning then text", func(t *testing.T) {
		rc := &ResponsesContext{CreatedAt: 7, Model: "pub", Request: req, Store: true}
		s := ChatToResponsesStream(NewSliceStream(oaEvents(deepseekStream...)), rc)
		out, err := collect(s)
		if err != nil {
			t.Fatal(err)
		}
		a := aggResponses(t, out)
		want := "response.created response.in_progress " +
			"response.output_item.added response.reasoning_summary_part.added response.reasoning_summary_text.delta response.reasoning_summary_text.delta " +
			"response.reasoning_summary_text.done response.reasoning_summary_part.done response.output_item.done " +
			"response.output_item.added response.content_part.added response.output_text.delta response.output_text.delta " +
			"response.output_text.done response.content_part.done response.output_item.done response.completed"
		if got := strings.Join(a.types, " "); got != want {
			t.Errorf("sequence:\n got %s\nwant %s", got, want)
		}
		if a.text != "答案是 4" || a.reasoning != "先算 2+2" {
			t.Errorf("agg = %+v", a)
		}
		jsonEq(t, `{"input_tokens":50,"input_tokens_details":{"cached_tokens":32},"output_tokens":20,"output_tokens_details":{"reasoning_tokens":8},"total_tokens":70}`, toJSON(a.final["usage"]))
		jsonEq(t, `[{"id":"rs_X","type":"reasoning","summary":[{"type":"summary_text","text":"先算 2+2"}]},
			{"id":"msg_X","type":"message","status":"completed","role":"assistant","content":[{"type":"output_text","text":"答案是 4","annotations":[],"logprobs":[]}]}]`,
			toJSON(stripIDs(a.final["output"])))
		if str(a.final["status"]) != "completed" || str(a.final["id"]) != rc.ID || s.Response() == nil {
			t.Errorf("final = %s", toJSON(a.final))
		}
		// Exact shapes of the leading events.
		first := obj(t, string(out[0].Data))
		if r := asMap(first["response"]); str(r["status"]) != "in_progress" || str(r["id"]) != rc.ID || len(asSlice(r["output"])) != 0 || r["usage"] != nil {
			t.Errorf("response.created = %s", out[0].Data)
		}
		jsonEq(t, `{"type":"response.content_part.added","sequence_number":10,"item_id":"msg_X","output_index":1,"content_index":0,"part":{"type":"output_text","text":"","annotations":[],"logprobs":[]}}`,
			toJSON(stripIDs(obj(t, string(out[10].Data)))))
		jsonEq(t, `{"type":"response.output_text.delta","sequence_number":11,"item_id":"msg_X","output_index":1,"content_index":0,"delta":"答案","logprobs":[]}`,
			toJSON(stripIDs(obj(t, string(out[11].Data)))))
	})
	t.Run("text then parallel tool calls", func(t *testing.T) {
		s := ChatToResponsesStream(NewSliceStream(oaEvents(openaiToolStream...)), &ResponsesContext{Model: "pub", Request: req})
		out, err := collect(s)
		if err != nil {
			t.Fatal(err)
		}
		a := aggResponses(t, out)
		jsonEq(t, `[{"id":"msg_X","type":"message","status":"completed","role":"assistant","content":[{"type":"output_text","text":"Let me look.","annotations":[],"logprobs":[]}]},
			{"id":"fc_X","type":"function_call","status":"completed","call_id":"call_A","name":"get_weather","arguments":"{\"city\":\"北京\"}"},
			{"id":"fc_X","type":"function_call","status":"completed","call_id":"call_B","name":"get_time","arguments":"{}"}]`,
			toJSON(stripIDs(a.final["output"])))
		// The message item closes before the first function call is announced.
		joined := strings.Join(a.types, " ")
		if !strings.Contains(joined, "response.output_text.done response.content_part.done response.output_item.done response.output_item.added response.function_call_arguments.delta") {
			t.Errorf("sequence: %s", joined)
		}
		jsonEq(t, `{"input_tokens":30,"input_tokens_details":{"cached_tokens":10},"output_tokens":12,"output_tokens_details":{"reasoning_tokens":0},"total_tokens":42}`, toJSON(a.final["usage"]))
	})
	t.Run("length and usage fallback", func(t *testing.T) {
		s := ChatToResponsesStream(NewSliceStream(oaEvents(
			`{"choices":[{"index":0,"delta":{"content":"par"},"finish_reason":null}]}`,
			`{"choices":[{"index":0,"delta":{},"finish_reason":"length"}]}`)), &ResponsesContext{Model: "pub", Request: req})
		s.UsageFallback = func() core.Usage { return core.Usage{PromptTokens: 3, CompletionTokens: 1} }
		out, err := collect(s)
		if err != nil {
			t.Fatal(err)
		}
		a := aggResponses(t, out)
		if a.finalType != "response.incomplete" || str(asMap(a.final["incomplete_details"])["reason"]) != "max_output_tokens" {
			t.Errorf("final = %s %s", a.finalType, toJSON(a.final))
		}
		if n, _ := toInt(asMap(a.final["usage"])["total_tokens"]); n != 4 {
			t.Errorf("usage = %s", toJSON(a.final["usage"]))
		}
	})
	t.Run("empty stream still yields a completed response", func(t *testing.T) {
		out, err := collect(ChatToResponsesStream(NewSliceStream(nil), &ResponsesContext{Model: "pub", Request: req}))
		if err != nil {
			t.Fatal(err)
		}
		if a := aggResponses(t, out); strings.Join(a.types, " ") != "response.created response.in_progress response.completed" {
			t.Errorf("sequence: %v", a.types)
		}
	})
	t.Run("in-band error before any output is returned as an error", func(t *testing.T) {
		s := ChatToResponsesStream(NewSliceStream(oaEvents(`{"error":{"message":"boom","type":"rate_limit_error"}}`)), &ResponsesContext{Request: req})
		_, err := s.Recv()
		var ce *core.Error
		if !errors.As(err, &ce) || ce.Status != 429 {
			t.Fatalf("err = %v", err)
		}
		if _, err2 := s.Recv(); err2 != err {
			t.Errorf("error is not sticky: %v", err2)
		}
	})
	t.Run("abort as failed keeps pending events", func(t *testing.T) {
		s := ChatToResponsesStream(NewSliceStream(oaEvents(deepseekStream[4])), &ResponsesContext{Model: "pub", Request: req})
		first, err := s.Recv()
		if err != nil || first.Event != "response.created" {
			t.Fatalf("first = %v %v", first.Event, err)
		}
		tail := s.Abort(core.NewError(502, core.CodeUpstreamError, "upstream cut"), "")
		a := aggResponses(t, append([]core.StreamEvent{first}, tail...))
		if a.finalType != "response.failed" || str(a.final["status"]) != "failed" || str(asMap(a.final["error"])["message"]) != "upstream cut" || a.text != "答案" {
			t.Errorf("agg = %+v", a)
		}
		if _, err := s.Recv(); err == nil {
			t.Error("Recv after Abort must end")
		}
	})
	t.Run("abort as content_filter discards undelivered text", func(t *testing.T) {
		s := ChatToResponsesStream(NewSliceStream(oaEvents(deepseekStream[4], deepseekStream[5])), &ResponsesContext{Model: "pub", Request: req})
		var got []core.StreamEvent
		for i := 0; i < 2; i++ { // created, in_progress; the text delta stays queued
			ev, _ := s.Recv()
			got = append(got, ev)
		}
		tail := s.Abort(nil, "content_filter")
		if len(tail) != 1 || tail[0].Event != "response.incomplete" || strings.Contains(string(tail[0].Data), "答案") {
			t.Fatalf("tail = %v", tail)
		}
		r := asMap(obj(t, string(tail[0].Data))["response"])
		if str(asMap(r["incomplete_details"])["reason"]) != "content_filter" || len(asSlice(r["output"])) != 0 {
			t.Errorf("response = %s", toJSON(r))
		}
	})
}

func TestResponsesMeterAndTexts(t *testing.T) {
	events := []core.StreamEvent{
		{Event: "response.created", Data: []byte(`{"type":"response.created","sequence_number":0,"response":{"id":"resp_up1","status":"in_progress","usage":null}}`)},
		{Event: "response.output_text.delta", Data: []byte(`{"type":"response.output_text.delta","sequence_number":1,"delta":"你好","item_id":"msg_1"}`)},
		{Event: "response.function_call_arguments.delta", Data: []byte(`{"type":"response.function_call_arguments.delta","sequence_number":2,"delta":"{\"a\":1}"}`)},
		{Event: "response.completed", Data: []byte(`{"type":"response.completed","sequence_number":3,"response":{"id":"resp_up1","status":"completed","usage":{"input_tokens":11,"output_tokens":7,"total_tokens":18,"input_tokens_details":{"cached_tokens":4},"output_tokens_details":{"reasoning_tokens":2}}}}`)},
	}
	m := NewResponsesMeter(true, 1024)
	for _, ev := range events {
		m.Observe(ev)
	}
	u, ok := m.Usage()
	if !ok || u != (core.Usage{PromptTokens: 11, CompletionTokens: 7, CacheReadTokens: 4, ReasoningTokens: 2}) {
		t.Errorf("usage = %+v %v", u, ok)
	}
	if m.Text() != "你好" || m.ID() != "resp_up1" || m.Status() != "completed" || m.NextSequence() != 4 || m.StreamError() != nil || m.OutputChars() != len("你好")+7 {
		t.Errorf("meter = %q %q %q %d %v %d", m.Text(), m.ID(), m.Status(), m.NextSequence(), m.StreamError(), m.OutputChars())
	}
	if r := m.Response(); str(r["id"]) != "resp_up1" {
		t.Errorf("Response() = %v", r)
	}
	if ResponsesDeltaText(events[1]) != "你好" || ResponsesDeltaText(events[2]) != "" || ResponsesDeltaText(core.StreamEvent{Data: events[1].Data}) != "你好" {
		t.Error("ResponsesDeltaText")
	}
	for name, data := range map[string]string{
		"error event":     `{"type":"error","code":"rate_limit_exceeded","message":"slow down","sequence_number":1}`,
		"response.failed": `{"type":"response.failed","sequence_number":1,"response":{"id":"r","status":"failed","error":{"code":"server_error","message":"bad"}}}`,
	} {
		fm := NewResponsesMeter(false, 0)
		fm.Observe(core.StreamEvent{Data: []byte(data)})
		if fm.StreamError() == nil {
			t.Errorf("%s: no stream error", name)
		}
	}
	// truncation of captured text
	tm := NewResponsesMeter(true, 3)
	tm.Observe(events[1])
	if len(tm.Text()) > 3 {
		t.Errorf("captured text not capped: %q", tm.Text())
	}

	body := obj(t, `{"instructions":"sys 13800138000","input":[{"role":"user","content":"a 13800138000"},{"type":"message","role":"user","content":[{"type":"input_text","text":"b"},{"type":"input_image","image_url":"u"}]},{"type":"function_call_output","call_id":"c","output":"tool out"},{"type":"function_call","call_id":"c","name":"n","arguments":"{}"}]}`)
	before := string(toJSON(body))
	var roles []string
	out, n := MapResponsesInputTexts(body, func(role, s string) string {
		roles = append(roles, role)
		return strings.ReplaceAll(s, "13800138000", "***")
	})
	if n != 2 || string(toJSON(body)) != before {
		t.Errorf("n = %d, mutated = %v", n, string(toJSON(body)) != before)
	}
	if strings.Join(roles, ",") != "system,user,user,tool" || strings.Contains(string(toJSON(out)), "13800138000") {
		t.Errorf("roles = %v out = %s", roles, toJSON(out))
	}
	if same, n := MapResponsesInputTexts(body, func(_, s string) string { return s }); n != 0 || toJSON(same) == nil {
		t.Error("identity mapping must report 0 changes")
	}
	if out, n := MapResponsesInputTexts(obj(t, `{"input":"hello"}`), func(_, s string) string { return s + "!" }); n != 1 || str(out["input"]) != "hello!" {
		t.Errorf("string input: %v", out)
	}
	if EstimateResponsesTokens(body) < 1000 || string(toJSON(body)) != before {
		t.Error("EstimateResponsesTokens: image not counted or input mutated")
	}
	masked, n, err := MapResponsesOutputTexts([]byte(`{"output":[{"type":"message","content":[{"type":"output_text","text":"secret"},{"type":"refusal","refusal":"secret"}]},{"type":"function_call","arguments":"secret"}]}`),
		func(s string) string { return "[x]" })
	if err != nil || n != 1 || strings.Count(string(masked), "secret") != 2 {
		t.Errorf("MapResponsesOutputTexts = %s %d %v", masked, n, err)
	}
	items := ResponsesInputItems("hi")
	jsonEq(t, `[{"type":"message","role":"user","content":[{"type":"input_text","text":"hi"}]}]`, toJSON(items))
	if ResponsesInputItems(5) != nil || ResponsesInputItems("") != nil {
		t.Error("ResponsesInputItems on non-input")
	}
	ev := ResponsesErrorEvent(core.NewError(502, core.CodeUpstreamError, "x"), 9)
	jsonEq(t, `{"type":"error","code":"upstream_error","message":"x","param":null,"sequence_number":9}`, ev.Data)
}

var responsesFuzzSeeds = []string{
	`{"model":"m","input":"hi","instructions":"s","tools":[{"type":"function","name":"f","parameters":{}}],"tool_choice":"auto"}`,
	`{"input":[null,1,"x",{},{"role":"user"},{"role":"user","content":[null,{"type":"input_text"},{"type":"input_image"},{"type":"input_file"}]},{"type":"function_call"},{"type":"function_call","call_id":1,"name":2,"arguments":{"a":1}},{"type":"function_call_output","call_id":"c","output":[null,{"type":"input_image"}]},{"type":"reasoning","summary":3}]}`,
	`{"input":"x","tools":[null,{},{"type":"function"},{"type":"function","name":"a","parameters":1,"strict":"y"}],"tool_choice":{"type":"allowed_tools","tools":[null,{"type":"function"}]},"text":{"format":{"type":"json_schema"}},"reasoning":7,"max_output_tokens":1e99,"metadata":[],"temperature":"hot"}`,
	`{"output":[null,{"type":"message","content":[null,{"type":"output_text","text":1}]}],"usage":{"input_tokens":"x","input_tokens_details":[],"output_tokens":-4}}`,
	`{"type":"response.output_text.delta","delta":1,"sequence_number":"x"}`, `{"type":"response.completed","response":{"usage":[],"id":3}}`,
	`{"type":"response.failed","response":{"error":"x"}}`, `{"type":"error","code":{},"message":[]}`,
	`{"choices":[{"delta":{"tool_calls":[{"function":{"name":"a","arguments":"{"}},{"index":5,"id":"c"},{"index":-1},null]},"finish_reason":"length"}],"usage":{}}`,
	`{"choices":[{"message":{"content":[{"type":"text","text":"a"}],"tool_calls":[null,{"function":{"name":"n","arguments":[1]}}],"reasoning":"r","refusal":"no"},"finish_reason":"content_filter"}]}`,
}

// FuzzResponses asserts the Responses bridge never panics, never mutates its input and only emits valid JSON
// with consistent sequence numbers, and that a translated request is itself acceptable to the Anthropic translator.
func FuzzResponses(f *testing.F) {
	for _, s := range append(append([]string{}, fuzzSeeds...), responsesFuzzSeeds...) {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		usage := core.Usage{PromptTokens: 1, CompletionTokens: 2}
		rc := &ResponsesContext{Request: map[string]any{}}
		if body, err := decodeObject(data); err == nil {
			rc.Request = body
		}
		reqBefore := string(toJSON(rc.Request))
		if out, err := ChatToResponses(data, rc, usage); err == nil {
			raw := toJSON(out)
			if !json.Valid(raw) {
				t.Fatalf("invalid response JSON: %s", raw)
			}
			ResponsesOutputText(raw)
		}
		UsageFromResponses(data)
		ResponsesOutputText(data)
		if out, _, err := MapResponsesOutputTexts(data, func(s string) string { return s + "x" }); err == nil && !json.Valid(out) {
			t.Fatalf("invalid masked JSON: %s", out)
		}
		m := NewResponsesMeter(true, 16)
		for _, name := range []string{"", "response.output_text.delta", "response.completed", "error"} {
			ev := core.StreamEvent{Event: name, Data: data}
			m.Observe(ev)
			ResponsesDeltaText(ev)
		}
		m.Usage()
		m.Response()
		_ = m.Text() + m.ID() + m.Status()

		events := []core.StreamEvent{{Data: data}, {Data: data}, {Data: []byte(`{"choices":[{"delta":{"content":"x"}}]}`)}, {Data: data}}
		for _, abort := range []int{-1, 0, 3} {
			s := ChatToResponsesStream(NewSliceStream(events), rc)
			s.UsageFallback = func() core.Usage { return usage }
			var seq int64
			check := func(ev core.StreamEvent) {
				var e struct {
					Type string `json:"type"`
					Seq  *int64 `json:"sequence_number"`
				}
				if err := json.Unmarshal(ev.Data, &e); err != nil || e.Type != ev.Event || e.Seq == nil {
					t.Fatalf("bad event %q: %s", ev.Event, ev.Data)
				}
				if *e.Seq < seq {
					t.Fatalf("sequence_number went backwards: %d after %d", *e.Seq, seq)
				}
				seq = *e.Seq
			}
			for i := 0; i < 2000; i++ {
				if i == abort {
					for _, ev := range s.Abort(nil, "content_filter") {
						check(ev)
					}
					for _, ev := range s.Abort(core.NewError(502, "x", "y"), "") {
						check(ev)
					}
				}
				ev, err := s.Recv()
				if err != nil {
					if _, err2 := s.Recv(); err2 == nil {
						t.Fatal("stream resumed after an error")
					}
					break
				}
				check(ev)
			}
			_ = s.Close()
		}

		body, err := decodeObject(data)
		if err != nil {
			return
		}
		before := string(toJSON(body))
		for _, history := range [][]any{nil, asSlice(body["input"]), {nil, 1, body}} {
			out, err := ResponsesToChatRequest(body, history)
			if err != nil {
				var re *ResponsesError
				if !errors.As(err, &re) || re.Message == "" {
					t.Fatalf("untyped translation error: %v", err)
				}
				continue
			}
			if toJSON(out) == nil {
				t.Fatal("unencodable chat request")
			}
			if _, err := OpenAIToAnthropicRequest(out, 1024); err != nil {
				t.Fatalf("bridged request rejected by the Anthropic translator: %v\n%s", err, toJSON(out))
			}
			EstimateRequestTokens(out, core.FormatOpenAI)
		}
		MapResponsesInputTexts(body, func(_, s string) string { return s + "!" })
		EstimateResponsesTokens(body)
		ResponsesInputItems(body["input"])
		if after := string(toJSON(body)); after != before {
			t.Fatalf("input mutated:\nbefore %s\nafter  %s", before, after)
		}
		if after := string(toJSON(rc.Request)); after != reqBefore {
			t.Fatalf("request echo mutated:\nbefore %s\nafter  %s", reqBefore, after)
		}
	})
}
