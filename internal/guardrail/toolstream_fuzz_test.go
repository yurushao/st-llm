package guardrail

import (
	"errors"
	"io"
	"strings"
	"testing"
)

var gateFuzzAllowed = map[string]bool{"get_weather": true, "lookup": true}

// assertReleased checks the one property that matters: whatever the gate released, a client — however it
// accumulates name fragments — sees no tool call under a name the policy does not allow.
func assertReleased(t *testing.T, released []string, err error) {
	t.Helper()
	concat, first, last := clientNames(t, released)
	for key, name := range concat {
		for sem, seen := range map[string]string{"concat": name, "first": first[key], "last": last[key]} {
			if seen != "" && !gateFuzzAllowed[seen] {
				t.Fatalf("a client (%s semantics) sees tool call %q at %s (gate ended with %v)\n%s", sem, seen, key, err, strings.Join(released, "\n"))
			}
		}
	}
	var denied *ToolDeniedError
	if errors.As(err, &denied) {
		for key, name := range concat { // nothing that was held is released on a block
			if name != "" {
				t.Fatalf("tool call %q (%s) was released although the stream was refused", name, key)
			}
		}
	}
}

// FuzzToolGateSplit builds a well-formed chat stream whose tool-call names and arguments are cut at fuzzed
// positions and interleaved, and checks the release property plus: a stream with only allowed calls is
// delivered completely.
func FuzzToolGateSplit(f *testing.F) {
	f.Add([]byte{0, 3, 1, 4, 1, 5, 9, 2, 6}, uint8(2), false)
	f.Add([]byte{7, 7, 7, 1, 0, 200, 31}, uint8(3), true)
	f.Add([]byte{}, uint8(1), false)
	names := []string{"get_weather", "lookup", "delete_db", "get_weather_and_delete", "rm", "get", "weather", "Get_Weather"}
	f.Fuzz(func(t *testing.T, seed []byte, ncalls uint8, resend bool) {
		n := int(ncalls%4) + 1
		next := func() int {
			if len(seed) == 0 {
				return 0
			}
			b := int(seed[0])
			seed = seed[1:]
			return b
		}
		type frag struct {
			idx        int
			name, args string
			first      bool
		}
		var frags []frag
		allAllowed := true
		wantArgs := map[int]string{}
		for i := 0; i < n; i++ {
			name := names[next()%len(names)]
			allAllowed = allAllowed && gateFuzzAllowed[name]
			args := `{"city":"beijing","n":` + strings.Repeat("1", next()%5+1) + `}`
			wantArgs[i] = args
			first := true
			for len(name) > 0 {
				cut := next()%len(name) + 1
				if resend {
					cut = len(name)
				}
				frags = append(frags, frag{idx: i, name: name[:cut], first: first})
				name, first = name[cut:], false
			}
			if resend {
				frags = append(frags, frag{idx: i, name: names[0][:0] + frags[len(frags)-1].name})
			}
			for len(args) > 0 {
				cut := next()%len(args) + 1
				frags = append(frags, frag{idx: i, args: args[:cut]})
				args = args[cut:]
			}
		}
		// Interleave the calls' fragments, keeping each call's own order.
		var order []frag
		queues := make([][]frag, n)
		for _, fr := range frags {
			queues[fr.idx] = append(queues[fr.idx], fr)
		}
		for left := len(frags); left > 0; {
			q := next() % n
			for len(queues[q]) == 0 {
				q = (q + 1) % n
			}
			order = append(order, queues[q][0])
			queues[q] = queues[q][1:]
			left--
		}
		in := []string{chatDelta(`{"role":"assistant","content":"x"}`, "")}
		for _, fr := range order {
			id := ""
			if fr.first {
				id = "call"
			}
			in = append(in, toolDelta(fr.idx, id, fr.name, fr.args))
		}
		in = append(in, chatDelta(`{}`, "tool_calls"))
		for _, mode := range []string{"block", "rewrite"} {
			set := mustEngine(t, tpCfg("tp", "output", "deny", mode, rule("a", "get_weather|lookup", "allow"))).Select(nil)
			out, err := drain(NewToolGate(&sliceStream{evs: events(in...)}, set))
			assertReleased(t, out, err)
			if allAllowed {
				if !errors.Is(err, io.EOF) {
					t.Fatalf("%s: a stream of allowed calls was refused: %v", mode, err)
				}
				got := map[int]string{}
				for _, raw := range out {
					m := jsonBody(t, raw)
					for _, ch := range listField(m, "choices") {
						for _, tc := range listField(mapField(ch.(map[string]any), "delta"), "tool_calls") {
							tm := tc.(map[string]any)
							got[intField(tm, "index")] += strField(mapField(tm, "function"), "arguments")
						}
					}
				}
				for i, want := range wantArgs {
					if got[i] != want {
						t.Fatalf("%s: arguments of call %d: got %q want %q", mode, i, got[i], want)
					}
				}
			} else if mode == "block" && errors.Is(err, io.EOF) {
				t.Fatalf("a stream with a disallowed call ended normally")
			}
		}
	})
}

// FuzzToolGateRaw feeds arbitrary event payloads (one per line) and checks the release property.
func FuzzToolGateRaw(f *testing.F) {
	f.Add([]byte(toolDelta(0, "c", "get_weather", "{}") + "\n" + chatDelta(`{}`, "tool_calls")))
	f.Add([]byte(toolDelta(0, "c", "dele", "") + "\n" + toolDelta(0, "", "te_db", "{}")))
	f.Add([]byte(`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":"0","function":{"name":"rm"}},{"function":{"name":"get_weather"}}]}}]}`))
	f.Add([]byte(`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"name":"rm"}}]}}]}` + "\n[DONE]"))
	f.Add([]byte(`{"choices":[{"delta":{"function_call":{"name":"rm"}}},{"index":1,"delta":{"tool_calls":[{"index":1e2,"custom":{"name":"x"}}]}}]}`))
	f.Add([]byte(`{"type":"content_block_start","index":0,"content_block":{"type":"tool_use","name":"rm"}}` + "\n" + `{"type":"content_block_stop","index":0}`))
	f.Add([]byte(`{"choices":[{"index":0,"message":{"tool_calls":[{"function":{"name":"rm"}}]}}]}`))
	block := mustEngine(f, tpCfg("tp", "output", "deny", "block", rule("a", "get_weather|lookup", "allow"))).Select(nil)
	rewrite := mustEngine(f, tpCfg("tp", "output", "deny", "rewrite", rule("a", "get_weather|lookup", "allow"))).Select(nil)
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<16 {
			return
		}
		lines := strings.Split(string(data), "\n")
		for _, set := range []*Set{block, rewrite} {
			out, err := drain(NewToolGate(&sliceStream{evs: events(lines...)}, set))
			assertReleased(t, out, err)
		}
	})
}
