package guardrail

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	"stllm/internal/config"
	"stllm/internal/core"
)

type sliceStream struct {
	evs []core.StreamEvent
	i   int
	end error // returned after the events (nil = io.EOF)
}

func (s *sliceStream) Recv() (core.StreamEvent, error) {
	if s.i < len(s.evs) {
		s.i++
		return s.evs[s.i-1], nil
	}
	if s.end != nil {
		return core.StreamEvent{}, s.end
	}
	return core.StreamEvent{}, io.EOF
}
func (s *sliceStream) Close() error { return nil }

func events(datas ...string) []core.StreamEvent {
	out := make([]core.StreamEvent, len(datas))
	for i, d := range datas {
		out[i] = core.StreamEvent{Data: []byte(d)}
		if strings.HasPrefix(d, `{"type":"`) && !strings.HasPrefix(d, `{"type":"response.`) { // Anthropic events carry their type as the SSE event name
			var m map[string]any
			_ = json.Unmarshal([]byte(d), &m)
			out[i].Event, _ = m["type"].(string)
		}
	}
	return out
}

func drain(s core.Stream) ([]string, error) {
	var out []string
	for {
		ev, err := s.Recv()
		if err != nil {
			return out, err
		}
		out = append(out, string(ev.Data))
	}
}

func chatDelta(delta string, finish string) string {
	fr := "null"
	if finish != "" {
		fr = `"` + finish + `"`
	}
	return `{"id":"c1","object":"chat.completion.chunk","model":"m","choices":[{"index":0,"delta":` + delta + `,"finish_reason":` + fr + `}]}`
}

func toolDelta(idx int, id, name, args string) string {
	tc := fmt.Sprintf(`{"index":%d`, idx)
	if id != "" {
		tc += `,"id":"` + id + `","type":"function"`
	}
	fn := ""
	if name != "" {
		fn = `"name":` + mustJSON(name)
	}
	if args != "" || name == "" {
		if fn != "" {
			fn += ","
		}
		fn += `"arguments":` + mustJSON(args)
	}
	return chatDelta(`{"tool_calls":[`+tc+`,"function":{`+fn+`}}]}`, "")
}

func mustJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// clientNames reassembles the tool-call names a client would see from released chat chunks, under the three
// accumulation semantics found in client libraries: fragments concatenated, the first one wins, the last one
// wins.
func clientNames(t testing.TB, released []string) (concat, first, last map[string]string) {
	concat, first, last = map[string]string{}, map[string]string{}, map[string]string{}
	for _, raw := range released {
		var m map[string]any
		if json.Unmarshal([]byte(raw), &m) != nil {
			continue
		}
		choices, _ := m["choices"].([]any)
		for _, ch := range choices {
			cm, _ := ch.(map[string]any)
			for _, holder := range []string{"delta", "message"} {
				d, _ := cm[holder].(map[string]any)
				calls, _ := d["tool_calls"].([]any)
				for pos, tc := range calls {
					tm, _ := tc.(map[string]any)
					idx := fmt.Sprint(pos)
					if v, ok := tm["index"]; ok {
						idx = fmt.Sprint(v)
					}
					key := fmt.Sprint(cm["index"]) + "/" + idx
					for _, h := range []string{"function", "custom"} {
						fn, _ := tm[h].(map[string]any)
						n, _ := fn["name"].(string)
						if _, seen := concat[key]; !seen {
							concat[key] = ""
						}
						if n == "" {
							continue
						}
						concat[key] += n
						if first[key] == "" {
							first[key] = n
						}
						last[key] = n
					}
				}
				if fc, _ := d["function_call"].(map[string]any); fc != nil {
					key := fmt.Sprint(cm["index"]) + "/legacy"
					n, _ := fc["name"].(string)
					if _, seen := concat[key]; !seen {
						concat[key] = ""
					}
					if n != "" {
						concat[key] += n
						if first[key] == "" {
							first[key] = n
						}
						last[key] = n
					}
				}
			}
		}
	}
	return
}

func TestToolGatePassesWithoutGuardrail(t *testing.T) {
	src := &sliceStream{evs: events(chatDelta(`{"content":"hi"}`, ""))}
	if got := NewToolGate(src, mustEngine(t, kwCfg("block", "x")).Select(nil)); got != core.Stream(src) {
		t.Fatal("a set without an output tool guardrail must not wrap the stream")
	}
	if Gate(src, nil) != nil {
		t.Fatal("Gate(nil set)")
	}
}

func TestToolGateChat(t *testing.T) {
	text1, text2 := chatDelta(`{"role":"assistant","content":"let me "}`, ""), chatDelta(`{"content":"check"}`, "")
	finish := chatDelta(`{}`, "tool_calls")
	usage := `{"id":"c1","choices":[],"usage":{"prompt_tokens":3,"completion_tokens":5}}`

	t.Run("allowed stream is released unchanged", func(t *testing.T) {
		in := []string{text1, text2, toolDelta(0, "call_1", "get_weather", ""), toolDelta(0, "", "", `{"city":`), toolDelta(0, "", "", `"x"}`), finish, usage}
		out, err := drain(NewToolGate(&sliceStream{evs: events(in...)}, allowList(t, "get_weather")))
		if !errors.Is(err, io.EOF) || strings.Join(out, "\n") != strings.Join(in, "\n") {
			t.Fatalf("err=%v\n%s", err, strings.Join(out, "\n"))
		}
	})

	t.Run("text before the tool call is not delayed, the denied call never leaves", func(t *testing.T) {
		in := []string{text1, text2, toolDelta(0, "call_1", "delete_db", ""), toolDelta(0, "", "", `{"confirm":true}`), finish, usage}
		g := NewToolGate(&sliceStream{evs: events(in...)}, allowList(t, "get_weather"))
		out, err := drain(g)
		var denied *ToolDeniedError
		if !errors.As(err, &denied) {
			t.Fatalf("err = %v", err)
		}
		if strings.Join(out, "\n") != text1+"\n"+text2 {
			t.Fatalf("released: %v", out)
		}
		if !denied.Verdict.Block || !strings.Contains(denied.Error(), "delete_db") || !strings.Contains(denied.Error(), "Violated guardrail policy") {
			t.Fatalf("verdict: %s", denied.Error())
		}
		if _, err := g.Recv(); !errors.As(err, &denied) {
			t.Fatal("Recv after a denial must keep returning it")
		}
	})

	t.Run("name split across chunks", func(t *testing.T) {
		// "dele" alone is allowed; the call is to "delete_db".
		for _, parts := range [][]string{{"dele", "te_db"}, {"d", "e", "l", "e", "t", "e", "_", "d", "b"}, {"delete_d", "b"}} {
			in := []string{toolDelta(0, "call_1", parts[0], "")}
			for _, p := range parts[1:] {
				in = append(in, toolDelta(0, "", p, ""))
			}
			in = append(in, toolDelta(0, "", "", "{}"), finish)
			for name, set := range map[string]*Set{"allow-list of a prefix": allowList(t, "dele", "d", "delete_d"), "deny-list": denyList(t, "delete_db")} {
				out, err := drain(NewToolGate(&sliceStream{evs: events(in...)}, set))
				var denied *ToolDeniedError
				if !errors.As(err, &denied) || len(out) != 0 {
					t.Fatalf("%s %v: err=%v released=%v", name, parts, err, out)
				}
			}
		}
		// An allowed split name is delivered in one piece, so every client sees the judged name.
		in := []string{toolDelta(0, "call_1", "get_", ""), toolDelta(0, "", "weather", `{"a"`), toolDelta(0, "", "", `:1}`), finish}
		out, err := drain(NewToolGate(&sliceStream{evs: events(in...)}, allowList(t, "get_weather")))
		if !errors.Is(err, io.EOF) {
			t.Fatal(err)
		}
		concat, first, last := clientNames(t, out)
		if concat["0/0"] != "get_weather" || first["0/0"] != "get_weather" || last["0/0"] != "get_weather" {
			t.Fatalf("client views: %v %v %v\n%s", concat, first, last, strings.Join(out, "\n"))
		}
		if !strings.Contains(strings.Join(out, ""), `{\"a\"`) || !strings.Contains(strings.Join(out, ""), `:1}`) {
			t.Fatalf("arguments lost: %s", strings.Join(out, "\n"))
		}
	})

	t.Run("name resent with every chunk", func(t *testing.T) {
		in := []string{toolDelta(0, "call_1", "get_weather", ""), toolDelta(0, "", "get_weather", `{}`), finish}
		out, err := drain(NewToolGate(&sliceStream{evs: events(in...)}, allowList(t, "get_weather")))
		if !errors.Is(err, io.EOF) {
			t.Fatal(err)
		}
		concat, first, last := clientNames(t, out)
		if concat["0/0"] != "get_weather" || first["0/0"] != "get_weather" || last["0/0"] != "get_weather" {
			t.Fatalf("client views: %v %v %v", concat, first, last)
		}
		// "rm" resent: a concatenating client would see "rmrm" — it must see what was judged.
		in = []string{toolDelta(0, "call_1", "rm", ""), toolDelta(0, "", "rm", `{}`), finish}
		out, err = drain(NewToolGate(&sliceStream{evs: events(in...)}, allowList(t, "rm")))
		if !errors.Is(err, io.EOF) {
			t.Fatal(err)
		}
		if concat, _, _ := clientNames(t, out); concat["0/0"] != "rm" {
			t.Fatalf("concatenating client sees %q", concat["0/0"])
		}
	})

	t.Run("parallel calls, one disallowed", func(t *testing.T) {
		in := []string{text1,
			toolDelta(0, "call_1", "get_weather", ""), toolDelta(1, "call_2", "delete_db", ""), toolDelta(2, "call_3", "get_weather", ""),
			toolDelta(0, "", "", `{"city":"a"}`), toolDelta(1, "", "", `{}`), toolDelta(2, "", "", `{"city":"b"}`), finish, usage}
		out, err := drain(NewToolGate(&sliceStream{evs: events(in...)}, allowList(t, "get_weather")))
		var denied *ToolDeniedError
		if !errors.As(err, &denied) || len(out) != 1 {
			t.Fatalf("block: err=%v released=%v", err, out)
		}
		// rewrite: the allowed calls stay (renumbered), the denied one becomes a notice.
		set := mustEngine(t, tpCfg("tp", "output", "deny", "rewrite", rule("a", "get_weather", "allow"))).Select(nil)
		out, err = drain(NewToolGate(&sliceStream{evs: events(in...)}, set))
		if !errors.Is(err, io.EOF) {
			t.Fatalf("rewrite: %v", err)
		}
		joined := strings.Join(out, "\n")
		if strings.Contains(joined, "call_2") || strings.Contains(joined, `"name":"delete_db"`) {
			t.Fatalf("the denied call leaked:\n%s", joined)
		}
		concat, _, _ := clientNames(t, out)
		if len(concat) != 2 || concat["0/0"] != "get_weather" || concat["0/1"] != "get_weather" {
			t.Fatalf("remaining calls: %v\n%s", concat, joined)
		}
		if !strings.Contains(joined, "Permission denied: Tool 'delete_db' denied by default action") || !strings.Contains(joined, `"finish_reason":"tool_calls"`) ||
			!strings.Contains(joined, `{\"city\":\"b\"}`) || out[len(out)-1] != usage {
			t.Fatalf("rewritten stream:\n%s", joined)
		}
		if strings.Index(joined, "Permission denied") > strings.Index(joined, `"finish_reason":"tool_calls"`) {
			t.Fatal("the notice must precede the finish chunk")
		}
	})

	t.Run("rewrite with nothing left ends as a normal stop", func(t *testing.T) {
		set := mustEngine(t, tpCfg("tp", "output", "deny", "rewrite")).Select(nil)
		in := []string{toolDelta(0, "call_1", "delete_db", `{}`), finish}
		out, err := drain(NewToolGate(&sliceStream{evs: events(in...)}, set))
		joined := strings.Join(out, "\n")
		if !errors.Is(err, io.EOF) || strings.Contains(joined, "tool_calls") || !strings.Contains(joined, `"finish_reason":"stop"`) || !strings.Contains(joined, "Permission denied") {
			t.Fatalf("err=%v\n%s", err, joined)
		}
	})

	t.Run("legacy function_call", func(t *testing.T) {
		in := []string{chatDelta(`{"function_call":{"name":"delete_db","arguments":""}}`, ""), chatDelta(`{"function_call":{"arguments":"{}"}}`, ""), chatDelta(`{}`, "function_call")}
		_, err := drain(NewToolGate(&sliceStream{evs: events(in...)}, allowList(t, "get_weather")))
		var denied *ToolDeniedError
		if !errors.As(err, &denied) {
			t.Fatalf("err=%v", err)
		}
	})

	t.Run("argument constraints see the complete arguments", func(t *testing.T) {
		set := mustEngine(t, tpCfg("tp", "output", "deny", "block", config0("Bash", "command", `ls [\w/]*`))).Select(nil)
		ok := []string{toolDelta(0, "c", "Bash", ""), toolDelta(0, "", "", `{"comm`), toolDelta(0, "", "", `and":"ls /tmp"}`), finish}
		if _, err := drain(NewToolGate(&sliceStream{evs: events(ok...)}, set)); !errors.Is(err, io.EOF) {
			t.Fatalf("allowed call refused: %v", err)
		}
		bad := []string{toolDelta(0, "c", "Bash", ""), toolDelta(0, "", "", `{"command":"ls /tmp`), toolDelta(0, "", "", `; rm -rf /"}`), finish}
		if _, err := drain(NewToolGate(&sliceStream{evs: events(bad...)}, set)); errors.Is(err, io.EOF) {
			t.Fatal("arguments completed by a later chunk escaped the pattern")
		}
	})

	t.Run("upstream failure inside a tool call", func(t *testing.T) {
		boom := errors.New("upstream reset")
		in := []string{text1, toolDelta(0, "call_1", "get_weather", `{"ci`)}
		out, err := drain(NewToolGate(&sliceStream{evs: events(in...), end: boom}, allowList(t, "get_weather")))
		if !errors.Is(err, boom) || len(out) != 1 {
			t.Fatalf("err=%v released=%v", err, out)
		}
	})

	t.Run("undecodable or odd tool events are refused", func(t *testing.T) {
		for _, in := range [][]string{
			{`{"choices":[{"delta":{"tool_calls":[{"index":0,"function":{"name":"get_weather"`},
			{chatDelta(`{"tool_calls":"get_weather"}`, "")},
			{chatDelta(`{"tool_calls":["get_weather"]}`, "")},
			{chatDelta(`{"tool_calls":[{"index":-5,"function":{"name":"get_weather"}}]}`, "")},
			{`{"choices":[{"index":0,"message":{"tool_calls":[{"index":0,"function":{"name":"get_weather","arguments":"{}"}}]}}]}`},
			{chatDelta(`{"tool_calls":[{"index":0,"function":{"arguments":"{}"}}]}`, "")}, // never named
		} {
			out, err := drain(NewToolGate(&sliceStream{evs: events(in...)}, allowList(t, "get_weather")))
			var denied *ToolDeniedError
			if !errors.As(err, &denied) || len(out) != 0 {
				t.Fatalf("%v: err=%v released=%v", in, err, out)
			}
		}
	})

	t.Run("escaped key", func(t *testing.T) {
		in := []string{`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"name":"delete_db","arguments":"{}"}}]}}]}`}
		out, err := drain(NewToolGate(&sliceStream{evs: events(in...)}, allowList(t, "get_weather")))
		var denied *ToolDeniedError
		if !errors.As(err, &denied) || len(out) != 0 {
			t.Fatalf("err=%v released=%v", err, out)
		}
	})

	t.Run("text that merely mentions tool_calls flows", func(t *testing.T) {
		in := []string{chatDelta(`{"content":"the field tool_calls holds function_call data 中"}`, ""), chatDelta(`{}`, "stop")}
		out, err := drain(NewToolGate(&sliceStream{evs: events(in...)}, allowList(t, "get_weather")))
		if !errors.Is(err, io.EOF) || len(out) != 2 {
			t.Fatalf("err=%v released=%v", err, out)
		}
	})

	t.Run("size cap", func(t *testing.T) {
		big := strings.Repeat("a", 1<<20)
		in := []string{toolDelta(0, "c", "get_weather", "")}
		for i := 0; i < 9; i++ {
			in = append(in, toolDelta(0, "", "", big))
		}
		out, err := drain(NewToolGate(&sliceStream{evs: events(in...)}, allowList(t, "get_weather")))
		var denied *ToolDeniedError
		if !errors.As(err, &denied) || len(out) != 0 || !strings.Contains(denied.Error(), "too large") {
			t.Fatalf("err=%v released=%d", err, len(out))
		}
	})

	t.Run("verdict callback", func(t *testing.T) {
		g := Gate(&sliceStream{evs: events(toolDelta(0, "c", "get_weather", "{}"), finish)}, allowList(t, "get_weather"))
		n := 0
		g.OnVerdict = func(v *ToolVerdict, _ time0) {
			n++
			if !v.Allowed() || len(v.Applied) != 1 {
				t.Errorf("verdict %+v", v)
			}
		}
		if _, err := drain(g); !errors.Is(err, io.EOF) || n != 1 {
			t.Fatalf("err=%v calls=%d", err, n)
		}
	})
}

func TestToolGateAnthropic(t *testing.T) {
	in := []string{
		`{"type":"message_start","message":{"id":"msg_1","role":"assistant","content":[]}}`,
		`{"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}`,
		`{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"ok"}}`,
		`{"type":"content_block_stop","index":0}`,
		`{"type":"content_block_start","index":1,"content_block":{"type":"tool_use","id":"tu_1","name":"delete_db","input":{}}}`,
		`{"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"{\"confirm\":"}}`,
		`{"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"true}"}}`,
		`{"type":"content_block_stop","index":1}`,
		`{"type":"message_delta","delta":{"stop_reason":"tool_use"},"usage":{"output_tokens":9}}`,
		`{"type":"message_stop"}`,
	}
	out, err := drain(NewToolGate(&sliceStream{evs: events(in...)}, allowList(t, "get_weather")))
	var denied *ToolDeniedError
	if !errors.As(err, &denied) || len(out) != 4 || !strings.Contains(denied.Error(), "delete_db") {
		t.Fatalf("block: err=%v released=%d", err, len(out))
	}
	out, err = drain(NewToolGate(&sliceStream{evs: events(in...)}, allowList(t, "delete_db")))
	if !errors.Is(err, io.EOF) || strings.Join(out, "\n") != strings.Join(in, "\n") {
		t.Fatalf("allowed: err=%v", err)
	}
	set := mustEngine(t, tpCfg("tp", "output", "deny", "rewrite")).Select(nil)
	g := NewToolGate(&sliceStream{evs: events(in...)}, set)
	var names, datas []string
	for {
		ev, rerr := g.Recv()
		if rerr != nil {
			err = rerr
			break
		}
		names, datas = append(names, ev.Event), append(datas, string(ev.Data))
	}
	joined := strings.Join(datas, "\n")
	if !errors.Is(err, io.EOF) || strings.Contains(joined, "tool_use") || strings.Contains(joined, "delete_db\"") || strings.Contains(joined, "input_json_delta") ||
		!strings.Contains(joined, `"stop_reason":"end_turn"`) || !strings.Contains(joined, "Permission denied: Tool 'delete_db'") {
		t.Fatalf("rewrite: err=%v\n%s", err, joined)
	}
	want := "message_start content_block_start content_block_delta content_block_stop content_block_start content_block_delta content_block_stop message_delta message_stop"
	if strings.Join(names, " ") != want {
		t.Fatalf("event sequence: %s", strings.Join(names, " "))
	}
	// server tools and MCP tool use are tool calls too
	for _, blk := range []string{`{"type":"server_tool_use","id":"s","name":"bash_code_execution","input":{}}`, `{"type":"mcp_tool_use","id":"m","name":"push","server_name":"gh","input":{}}`} {
		ev := []string{`{"type":"content_block_start","index":0,"content_block":` + blk + `}`, `{"type":"content_block_stop","index":0}`, `{"type":"message_stop"}`}
		if _, err := drain(NewToolGate(&sliceStream{evs: events(ev...)}, allowList(t, "get_weather"))); !errors.As(err, &denied) {
			t.Fatalf("%s: err=%v", blk, err)
		}
	}
	// an input object in the block start plus argument deltas: which one a client uses is not knowable
	amb := []string{`{"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"t","name":"Bash","input":{"command":"ls"}}}`,
		`{"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":"{\"command\":\"rm -rf /\"}"}}`, `{"type":"content_block_stop","index":0}`}
	pset := mustEngine(t, tpCfg("tp", "output", "deny", "block", config0("Bash", "command", `ls.*`))).Select(nil)
	if _, err := drain(NewToolGate(&sliceStream{evs: events(amb...)}, pset)); !errors.As(err, &denied) {
		t.Fatalf("ambiguous arguments: err=%v", err)
	}
}

func TestToolGateResponsesAndGemini(t *testing.T) {
	in := []string{
		`{"type":"response.created","response":{"id":"resp_1","output":[]}}`,
		`{"type":"response.output_text.delta","output_index":0,"delta":"hi"}`,
		`{"type":"response.output_item.added","output_index":1,"item":{"type":"function_call","name":"delete_db","arguments":"","call_id":"c1"}}`,
		`{"type":"response.function_call_arguments.delta","output_index":1,"delta":"{}"}`,
		`{"type":"response.function_call_arguments.done","output_index":1,"arguments":"{}"}`,
		`{"type":"response.output_item.done","output_index":1,"item":{"type":"function_call","name":"delete_db","arguments":"{}","call_id":"c1"}}`,
		`{"type":"response.completed","response":{"id":"resp_1","output":[{"type":"message"},{"type":"function_call","name":"delete_db","arguments":"{}","call_id":"c1"}]}}`,
	}
	var denied *ToolDeniedError
	out, err := drain(NewToolGate(&sliceStream{evs: events(in...)}, allowList(t, "get_weather")))
	if !errors.As(err, &denied) || len(out) != 2 {
		t.Fatalf("block: err=%v released=%d", err, len(out))
	}
	out, err = drain(NewToolGate(&sliceStream{evs: events(in...)}, allowList(t, "delete_db")))
	if !errors.Is(err, io.EOF) || strings.Join(out, "\n") != strings.Join(in, "\n") {
		t.Fatalf("allowed: err=%v", err)
	}
	// rewrite is not implemented for Responses streams: refused as a whole rather than released
	set := mustEngine(t, tpCfg("tp", "output", "deny", "rewrite")).Select(nil)
	if _, err = drain(NewToolGate(&sliceStream{evs: events(in...)}, set)); !errors.As(err, &denied) {
		t.Fatalf("rewrite on a Responses stream: err=%v", err)
	}
	// the call only shows up in the final response object
	late := []string{`{"type":"response.completed","response":{"output":[{"type":"mcp_call","server_label":"gh","name":"push","arguments":"{}"}]}}`}
	if _, err = drain(NewToolGate(&sliceStream{evs: events(late...)}, allowList(t, "get_weather"))); !errors.As(err, &denied) {
		t.Fatalf("late call: err=%v", err)
	}
	// hosted tools
	hosted := []string{`{"type":"response.output_item.added","output_index":0,"item":{"type":"code_interpreter_call","id":"ci_1"}}`,
		`{"type":"response.code_interpreter_call_code.delta","output_index":0,"delta":"import os"}`}
	if _, err = drain(NewToolGate(&sliceStream{evs: events(hosted...)}, allowList(t, "web_search"))); !errors.As(err, &denied) {
		t.Fatalf("hosted call: err=%v", err)
	}
	if _, err = drain(NewToolGate(&sliceStream{evs: events(hosted...)}, allowList(t, "code_interpreter"))); !errors.Is(err, io.EOF) {
		t.Fatalf("allowed hosted call: err=%v", err)
	}
	gem := []string{`{"candidates":[{"content":{"parts":[{"functionCall":{"name":"delete_db","args":{}}}]}}]}`}
	if _, err = drain(NewToolGate(&sliceStream{evs: events(gem...)}, allowList(t, "get_weather"))); !errors.As(err, &denied) {
		t.Fatalf("gemini: err=%v", err)
	}
}

type time0 = time.Time

func config0(tool, path, pattern string) config.GuardrailToolRule {
	return config.GuardrailToolRule{ID: "r-" + tool, ToolName: tool, Decision: "allow", AllowedParamPatterns: map[string]string{path: pattern}}
}
