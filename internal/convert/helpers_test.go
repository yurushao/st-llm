package convert

import (
	"encoding/json"
	"errors"
	"io"
	"reflect"
	"sort"
	"strings"
	"testing"

	"stllm/internal/core"
)

// obj decodes a JSON object the way the gateway does (UseNumber).
func obj(t testing.TB, s string) map[string]any {
	t.Helper()
	m, err := decodeObject([]byte(s))
	if err != nil {
		t.Fatalf("bad test JSON: %v\n%s", err, s)
	}
	return m
}

func norm(t testing.TB, v any) any {
	t.Helper()
	var b []byte
	switch x := v.(type) {
	case []byte:
		b = x
	case string:
		b = []byte(x)
	default:
		b = toJSON(v)
	}
	var out any
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatalf("invalid JSON %q: %v", b, err)
	}
	return out
}

// jsonEq compares two JSON documents (or values) semantically.
func jsonEq(t testing.TB, want string, got any) {
	t.Helper()
	w, g := norm(t, want), norm(t, got)
	if !reflect.DeepEqual(w, g) {
		wb, _ := json.MarshalIndent(w, "", " ")
		gb, _ := json.MarshalIndent(g, "", " ")
		t.Fatalf("JSON mismatch\nwant: %s\n got: %s", wb, gb)
	}
}

// oaEvents builds OpenAI-format stream events from raw data payloads.
func oaEvents(lines ...string) []core.StreamEvent {
	out := make([]core.StreamEvent, len(lines))
	for i, l := range lines {
		out[i] = core.StreamEvent{Data: []byte(l)}
	}
	return out
}

// anEvents builds Anthropic-format stream events; the SSE event name is taken from the payload "type".
func anEvents(lines ...string) []core.StreamEvent {
	out := make([]core.StreamEvent, len(lines))
	for i, l := range lines {
		var t struct {
			Type string `json:"type"`
		}
		_ = json.Unmarshal([]byte(l), &t)
		out[i] = core.StreamEvent{Event: t.Type, Data: []byte(l)}
	}
	return out
}

func collect(s core.Stream) ([]core.StreamEvent, error) {
	var out []core.StreamEvent
	for {
		ev, err := s.Recv()
		if err != nil {
			if err == io.EOF {
				return out, nil
			}
			return out, err
		}
		out = append(out, ev)
	}
}

// errStream yields its events and then a non-EOF error; it records Close calls.
type errStream struct {
	events []core.StreamEvent
	err    error
	closed int
}

func (s *errStream) Recv() (core.StreamEvent, error) {
	if len(s.events) == 0 {
		if s.err == nil {
			return core.StreamEvent{}, io.EOF
		}
		return core.StreamEvent{}, s.err
	}
	ev := s.events[0]
	s.events = s.events[1:]
	return ev, nil
}

func (s *errStream) Close() error { s.closed++; return nil }

type aggTool struct{ ID, Name, Args string }

type agg struct {
	Text, Reasoning string
	Tools           []aggTool
	Finish          string
	Usage           *core.Usage
	ID, Model       string
}

// aggOpenAI folds OpenAI chunks the way a client SDK does and checks basic chunk invariants.
func aggOpenAI(t testing.TB, events []core.StreamEvent) agg {
	t.Helper()
	var a agg
	tools := map[int]*aggTool{}
	for i, ev := range events {
		if ev.Event != "" {
			t.Fatalf("event %d: OpenAI events must have empty Event, got %q", i, ev.Event)
		}
		var c struct {
			ID, Model, Object string
			Choices           []struct {
				Delta struct {
					Role             string
					Content          *string
					ReasoningContent *string `json:"reasoning_content"`
					ToolCalls        []struct {
						Index    int
						ID, Type string
						Function struct{ Name, Arguments string }
					} `json:"tool_calls"`
				}
				FinishReason *string `json:"finish_reason"`
			}
			Usage json.RawMessage
		}
		if err := json.Unmarshal(ev.Data, &c); err != nil {
			t.Fatalf("event %d: %v: %s", i, err, ev.Data)
		}
		if c.Object != "chat.completion.chunk" {
			t.Fatalf("event %d: object = %q", i, c.Object)
		}
		a.ID, a.Model = c.ID, c.Model
		if i == 0 && (len(c.Choices) != 1 || c.Choices[0].Delta.Role != "assistant") {
			t.Fatalf("first chunk must carry the assistant role: %s", ev.Data)
		}
		if len(c.Usage) > 0 && string(c.Usage) != "null" {
			u, ok := UsageFromOpenAI(ev.Data)
			if !ok {
				t.Fatalf("usage chunk not parseable: %s", ev.Data)
			}
			a.Usage = &u
			if len(c.Choices) != 0 {
				t.Fatalf("usage chunk must have empty choices: %s", ev.Data)
			}
			if !strings.Contains(string(ev.Data), `"choices":[]`) {
				t.Fatalf("usage chunk must encode choices as []: %s", ev.Data)
			}
		}
		for _, ch := range c.Choices {
			if ch.Delta.Content != nil {
				a.Text += *ch.Delta.Content
			}
			if ch.Delta.ReasoningContent != nil {
				a.Reasoning += *ch.Delta.ReasoningContent
			}
			for _, tc := range ch.Delta.ToolCalls {
				tl := tools[tc.Index]
				if tl == nil {
					tl = &aggTool{}
					tools[tc.Index] = tl
					if tc.ID == "" || tc.Type != "function" || tc.Function.Name == "" {
						t.Fatalf("first delta of tool %d must carry id/type/name: %s", tc.Index, ev.Data)
					}
				}
				if tc.ID != "" {
					tl.ID = tc.ID
				}
				if tc.Function.Name != "" {
					tl.Name = tc.Function.Name
				}
				tl.Args += tc.Function.Arguments
			}
			if ch.FinishReason != nil {
				a.Finish = *ch.FinishReason
			}
		}
	}
	idx := make([]int, 0, len(tools))
	for i := range tools {
		idx = append(idx, i)
	}
	sort.Ints(idx)
	for n, i := range idx {
		if n != i {
			t.Fatalf("tool call indexes not contiguous: %v", idx)
		}
		a.Tools = append(a.Tools, *tools[i])
	}
	return a
}

// aggAnthropic folds Anthropic events and enforces the event protocol: Event == data.type, message_start first,
// strictly sequential blocks (start, deltas, stop) with contiguous indexes, message_delta then message_stop last.
func aggAnthropic(t testing.TB, events []core.StreamEvent) agg {
	t.Helper()
	var a agg
	open, next := -1, 0
	kind := ""
	var seq []string
	for i, ev := range events {
		var e struct {
			Type    string
			Index   int
			Message struct {
				ID, Model, Role, Type string
				Usage                 json.RawMessage
			}
			ContentBlock struct {
				Type, ID, Name string
				Input          json.RawMessage
			} `json:"content_block"`
			Delta struct {
				Type, Text, Thinking string
				PartialJSON          string `json:"partial_json"`
				StopReason           string `json:"stop_reason"`
			}
			Usage json.RawMessage
		}
		if err := json.Unmarshal(ev.Data, &e); err != nil {
			t.Fatalf("event %d: %v: %s", i, err, ev.Data)
		}
		if e.Type == "" || e.Type != ev.Event {
			t.Fatalf("event %d: Event %q != data.type %q", i, ev.Event, e.Type)
		}
		seq = append(seq, e.Type)
		if (i == 0) != (e.Type == "message_start") {
			t.Fatalf("message_start must be exactly the first event; sequence %v", seq)
		}
		switch e.Type {
		case "message_start":
			a.ID, a.Model = e.Message.ID, e.Message.Model
			if e.Message.Role != "assistant" || e.Message.Type != "message" || len(e.Message.Usage) == 0 {
				t.Fatalf("bad message_start: %s", ev.Data)
			}
		case "content_block_start":
			if open != -1 || e.Index != next {
				t.Fatalf("event %d: block start out of order (open=%d next=%d): %s", i, open, next, ev.Data)
			}
			open, kind = e.Index, e.ContentBlock.Type
			next++
			if kind == "tool_use" {
				if e.ContentBlock.ID == "" || string(e.ContentBlock.Input) != "{}" {
					t.Fatalf("bad tool_use start: %s", ev.Data)
				}
				a.Tools = append(a.Tools, aggTool{ID: e.ContentBlock.ID, Name: e.ContentBlock.Name})
			}
		case "content_block_delta":
			if open != e.Index {
				t.Fatalf("event %d: delta for block %d while %d is open", i, e.Index, open)
			}
			switch e.Delta.Type {
			case "text_delta":
				if kind != "text" {
					t.Fatalf("text_delta in %s block", kind)
				}
				a.Text += e.Delta.Text
			case "thinking_delta":
				if kind != "thinking" {
					t.Fatalf("thinking_delta in %s block", kind)
				}
				a.Reasoning += e.Delta.Thinking
			case "input_json_delta":
				if kind != "tool_use" {
					t.Fatalf("input_json_delta in %s block", kind)
				}
				a.Tools[len(a.Tools)-1].Args += e.Delta.PartialJSON
			case "signature_delta":
			default:
				t.Fatalf("unknown delta type: %s", ev.Data)
			}
		case "content_block_stop":
			if open != e.Index {
				t.Fatalf("event %d: stop for block %d while %d is open", i, e.Index, open)
			}
			open = -1
		case "message_delta":
			if open != -1 {
				t.Fatalf("message_delta while a block is open")
			}
			a.Finish = e.Delta.StopReason
			u, ok := UsageFromAnthropic(ev.Data)
			if !ok {
				t.Fatalf("message_delta without usage: %s", ev.Data)
			}
			a.Usage = &u
		case "message_stop":
			if i != len(events)-1 || seq[len(seq)-2] != "message_delta" {
				t.Fatalf("message_stop must be last and follow message_delta: %v", seq)
			}
		default:
			t.Fatalf("unexpected event type %q", e.Type)
		}
	}
	return a
}

func wantCoreErr(t testing.TB, err error, status int) *core.Error {
	t.Helper()
	var ce *core.Error
	if !errors.As(err, &ce) {
		t.Fatalf("want *core.Error, got %T %v", err, err)
	}
	if ce.Status != status {
		t.Fatalf("status = %d, want %d (%v)", ce.Status, status, ce)
	}
	return ce
}
