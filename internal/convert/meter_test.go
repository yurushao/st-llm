package convert

import (
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"

	"stllm/internal/core"
)

func feed(m *Meter, events []core.StreamEvent) *Meter {
	for _, ev := range events {
		m.Observe(ev)
	}
	return m
}

func TestMeterOpenAI(t *testing.T) {
	for _, format := range []string{core.FormatOpenAI, core.FormatAzure} {
		m := feed(NewMeter(format, true, 0), oaEvents(deepseekStream...))
		u, ok := m.Usage()
		want := core.Usage{PromptTokens: 50, CompletionTokens: 20, CacheReadTokens: 32, ReasoningTokens: 8}
		if !ok || u != want {
			t.Errorf("usage = %+v %v", u, ok)
		}
		if m.Text() != "答案是 4" || m.FinishReason() != "stop" || m.StreamError() != nil {
			t.Errorf("text=%q finish=%q err=%v", m.Text(), m.FinishReason(), m.StreamError())
		}
		if want := utf8.RuneCountInString("先算 2+2" + "答案是 4"); m.OutputChars() != want {
			t.Errorf("chars = %d, want %d", m.OutputChars(), want)
		}
	}

	m := feed(NewMeter(core.FormatOpenAI, false, 0), oaEvents(openaiToolStream...))
	if m.Text() != "" {
		t.Errorf("text captured although captureText is off: %q", m.Text())
	}
	wantChars := len("Let me look.") + len("get_weather") + utf8.RuneCountInString(`{"city":"北京"}`) + len("get_time") + len("{}")
	if m.OutputChars() != wantChars || m.FinishReason() != "tool_calls" {
		t.Errorf("chars=%d (want %d) finish=%q", m.OutputChars(), wantChars, m.FinishReason())
	}

	// No usage reported.
	m = feed(NewMeter(core.FormatOpenAI, true, 0), oaEvents(deepseekStream[:6]...))
	if _, ok := m.Usage(); ok {
		t.Error("Usage must report false when the upstream never sent usage")
	}

	// In-band error; garbage is ignored.
	m = feed(NewMeter(core.FormatOpenAI, true, 0), oaEvents(`garbage`, `{"error":{"message":"quota","type":"rate_limit_error"}}`))
	if e := m.StreamError(); e == nil || e.Status != 429 || !e.Upstream || e.Message != "quota" {
		t.Errorf("stream error = %+v", e)
	}
}

func TestMeterAnthropic(t *testing.T) {
	m := feed(NewMeter(core.FormatAnthropic, true, 0), anEvents(anthropicFullStream...))
	u, ok := m.Usage()
	want := core.Usage{PromptTokens: 100, CompletionTokens: 89, CacheReadTokens: 70, CacheWriteTokens: 5}
	if !ok || u != want {
		t.Errorf("usage = %+v %v", u, ok)
	}
	if m.Text() != "我来查一下天气。" || m.FinishReason() != "tool_use" || m.StreamError() != nil {
		t.Errorf("text=%q finish=%q", m.Text(), m.FinishReason())
	}
	wantChars := len("The user wants weather.") + utf8.RuneCountInString("我来查一下天气。") + len("get_weather") + len(`{"city": "Beijing"}`) + len("get_time")
	if m.OutputChars() != wantChars {
		t.Errorf("chars = %d, want %d", m.OutputChars(), wantChars)
	}

	m = feed(NewMeter(core.FormatAnthropic, true, 0), anEvents(
		`{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"x"}}`,
		`{"type":"error","error":{"type":"overloaded_error","message":"Overloaded"}}`))
	if e := m.StreamError(); e == nil || e.Status != 503 || e.Message != "Overloaded" {
		t.Errorf("stream error = %+v", e)
	}
	if _, ok := m.Usage(); ok {
		t.Error("Usage must report false without usage events")
	}
}

func TestMeterTextCap(t *testing.T) {
	m := NewMeter(core.FormatOpenAI, true, 7)
	for _, s := range []string{"你好", "世界", "!"} { // 3 bytes per CJK rune: the cap falls inside the third rune
		m.Observe(core.StreamEvent{Data: toJSON(map[string]any{"choices": []any{map[string]any{"delta": map[string]any{"content": s}}}})})
	}
	if m.Text() != "你好" || !utf8.ValidString(m.Text()) {
		t.Errorf("capped text = %q", m.Text())
	}
	if m.OutputChars() != 5 {
		t.Errorf("OutputChars must keep counting past the cap: %d", m.OutputChars())
	}
}

// A converted stream must meter the same as its source.
func TestMeterAcrossConversion(t *testing.T) {
	src := feed(NewMeter(core.FormatAnthropic, true, 0), anEvents(anthropicFullStream...))
	out, err := collect(AnthropicToOpenAIStream(NewSliceStream(anEvents(anthropicFullStream...)), "", true))
	if err != nil {
		t.Fatal(err)
	}
	dst := feed(NewMeter(core.FormatOpenAI, true, 0), out)
	su, _ := src.Usage()
	du, ok := dst.Usage()
	if !ok || su != du || src.Text() != dst.Text() {
		t.Errorf("src %+v %q, dst %+v %q", su, src.Text(), du, dst.Text())
	}
	if dst.OutputChars() != src.OutputChars()+len("{}") { // the argument-less tool call gains an explicit "{}"
		t.Errorf("chars src=%d dst=%d", src.OutputChars(), dst.OutputChars())
	}
}

func TestDeltaText(t *testing.T) {
	cases := []struct{ format, data, want string }{
		{core.FormatOpenAI, `{"choices":[{"index":0,"delta":{"content":"你好"}}]}`, "你好"},
		{core.FormatAzure, `{"choices":[{"index":0,"delta":{"content":"hi"}}]}`, "hi"},
		{core.FormatOpenAI, `{"choices":[{"index":0,"delta":{"content":null,"reasoning_content":"secret"}}]}`, ""},
		{core.FormatOpenAI, `{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"{\"content\":1}"}}]}}]}`, ""},
		{core.FormatOpenAI, `{"choices":[{"index":0,"delta":{"content":"a"}},{"index":1,"delta":{"content":"b"}}]}`, "ab"},
		{core.FormatOpenAI, `{"choices":[],"usage":{"prompt_tokens":1}}`, ""},
		{core.FormatOpenAI, `not json "content"`, ""},
		{core.FormatAnthropic, `{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"你好"}}`, "你好"},
		{core.FormatAnthropic, `{"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"secret text"}}`, ""},
		{core.FormatAnthropic, `{"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":"{\"text\":1}"}}`, ""},
		{core.FormatAnthropic, `{"type":"content_block_start","index":0,"content_block":{"type":"text","text":"pre"}}`, "pre"},
		{core.FormatAnthropic, `{"type":"message_stop"}`, ""},
		{core.FormatAnthropic, `{"type":"ping"}`, ""},
	}
	for _, tc := range cases {
		if got := DeltaText(tc.format, core.StreamEvent{Data: []byte(tc.data)}); got != tc.want {
			t.Errorf("DeltaText(%s, %s) = %q, want %q", tc.format, tc.data, got, tc.want)
		}
	}
	// Concatenated DeltaText equals the Meter's text on both formats.
	for format, events := range map[string][]core.StreamEvent{
		core.FormatOpenAI:    oaEvents(deepseekStream...),
		core.FormatAnthropic: anEvents(anthropicFullStream...),
	} {
		var sb strings.Builder
		for _, ev := range events {
			sb.WriteString(DeltaText(format, ev))
		}
		if m := feed(NewMeter(format, true, 0), events); sb.String() != m.Text() || m.Text() == "" {
			t.Errorf("%s: DeltaText %q vs Meter %q", format, sb.String(), m.Text())
		}
	}
}

func TestSynthesizeStream(t *testing.T) {
	oaBody := `{"id":"chatcmpl-c1","object":"chat.completion","created":1700000000,"model":"deepseek-reasoner","choices":[{"index":0,"message":{"role":"assistant",
		"content":"答案是 4","reasoning_content":"2+2","tool_calls":[
			{"id":"call_1","type":"function","function":{"name":"f","arguments":"{\"a\":1}"}},
			{"id":"call_2","type":"function","function":{"name":"g","arguments":"{}"}}]},"finish_reason":"tool_calls"}],
		"usage":{"prompt_tokens":120,"completion_tokens":30,"total_tokens":150,"prompt_tokens_details":{"cached_tokens":100},"completion_tokens_details":{"reasoning_tokens":12}}}`
	anBody := `{"id":"msg_c2","type":"message","role":"assistant","model":"claude-x","content":[
		{"type":"thinking","thinking":"hmm","signature":"sig=="},
		{"type":"redacted_thinking","data":"opaque"},
		{"type":"text","text":"你好，"},{"type":"text","text":"world"},
		{"type":"tool_use","id":"toolu_1","name":"f","input":{"a":[1,2]}}],
		"stop_reason":"stop_sequence","stop_sequence":"END","usage":{"input_tokens":10,"cache_read_input_tokens":100,"cache_creation_input_tokens":20,"output_tokens":7}}`

	t.Run("openai", func(t *testing.T) {
		for _, includeUsage := range []bool{true, false} {
			s, err := SynthesizeStream(core.FormatOpenAI, []byte(oaBody), includeUsage)
			if err != nil {
				t.Fatal(err)
			}
			events, err := collect(s)
			if err != nil {
				t.Fatal(err)
			}
			a := aggOpenAI(t, events)
			if a.ID != "chatcmpl-c1" || a.Model != "deepseek-reasoner" || a.Text != "答案是 4" || a.Reasoning != "2+2" || a.Finish != "tool_calls" {
				t.Errorf("agg = %+v", a)
			}
			if want := []aggTool{{"call_1", "f", `{"a":1}`}, {"call_2", "g", `{}`}}; !reflect.DeepEqual(a.Tools, want) {
				t.Errorf("tools = %+v", a.Tools)
			}
			if c, _ := toInt(obj(t, string(events[0].Data))["created"]); c != 1700000000 {
				t.Errorf("created = %d", c)
			}
			m := feed(NewMeter(core.FormatOpenAI, true, 0), events)
			if m.Text() != ResponseText(core.FormatOpenAI, []byte(oaBody)) {
				t.Errorf("meter text %q", m.Text())
			}
			mu, ok := m.Usage()
			if ok != includeUsage {
				t.Fatalf("usage present = %v, includeUsage = %v", ok, includeUsage)
			}
			if bu, _ := UsageFromOpenAI([]byte(oaBody)); includeUsage && mu != bu {
				t.Errorf("meter usage %+v, body usage %+v", mu, bu)
			}
		}
	})

	t.Run("anthropic", func(t *testing.T) {
		s, err := SynthesizeStream(core.FormatAnthropic, []byte(anBody), false)
		if err != nil {
			t.Fatal(err)
		}
		events, err := collect(s)
		if err != nil {
			t.Fatal(err)
		}
		a := aggAnthropic(t, events)
		if a.ID != "msg_c2" || a.Model != "claude-x" || a.Text != "你好，world" || a.Reasoning != "hmm" || a.Finish != "stop_sequence" {
			t.Errorf("agg = %+v", a)
		}
		if want := []aggTool{{"toolu_1", "f", `{"a":[1,2]}`}}; !reflect.DeepEqual(a.Tools, want) {
			t.Errorf("tools = %+v", a.Tools)
		}
		jsonEq(t, `{"type":"content_block_start","index":1,"content_block":{"type":"redacted_thinking","data":"opaque"}}`, events[5].Data)
		jsonEq(t, `{"type":"content_block_delta","index":0,"delta":{"type":"signature_delta","signature":"sig=="}}`, events[3].Data)
		jsonEq(t, `{"type":"message_delta","delta":{"stop_reason":"stop_sequence","stop_sequence":"END"},
			"usage":{"input_tokens":10,"output_tokens":7,"cache_read_input_tokens":100,"cache_creation_input_tokens":20}}`, events[len(events)-2].Data)
		m := feed(NewMeter(core.FormatAnthropic, true, 0), events)
		mu, ok := m.Usage()
		bu, _ := UsageFromAnthropic([]byte(anBody))
		if !ok || mu != bu || m.Text() != ResponseText(core.FormatAnthropic, []byte(anBody)) || m.FinishReason() != "stop_sequence" {
			t.Errorf("meter usage %+v (body %+v) text %q", mu, bu, m.Text())
		}
	})

	t.Run("synthesized streams convert like live ones", func(t *testing.T) {
		s, _ := SynthesizeStream(core.FormatOpenAI, []byte(oaBody), true)
		out, err := collect(OpenAIToAnthropicStream(s, ""))
		if err != nil {
			t.Fatal(err)
		}
		a := aggAnthropic(t, out)
		if a.Text != "答案是 4" || a.Reasoning != "2+2" || len(a.Tools) != 2 || a.Finish != "tool_use" || a.Usage.PromptTokens != 120 {
			t.Errorf("agg = %+v", a)
		}
	})

	if _, err := SynthesizeStream(core.FormatOpenAI, []byte(`nope`), true); err == nil {
		t.Error("want error for invalid body")
	}
}
