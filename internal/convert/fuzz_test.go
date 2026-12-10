package convert

import (
	"encoding/json"
	"io"
	"testing"

	"stllm/internal/core"
)

var fuzzSeeds = []string{
	`{}`, `[]`, `null`, `"x"`, `1`, `{"messages":[]}`, `{"messages":[null,1,"x",{},{"role":"user"}]}`,
	`{"messages":[{"role":"user","content":[null,1,{"type":"text"},{"type":"image_url"},{"type":"image_url","image_url":null},{"type":"tool_result","content":[null]}]}]}`,
	`{"messages":[{"role":"assistant","content":null,"tool_calls":[null,{},{"function":null},{"id":1,"function":{"name":2,"arguments":3}}]},{"role":"tool"}],"tools":[null,{},{"function":{}},{"name":1}],"tool_choice":{"function":null}}`,
	`{"system":[null,{"type":"text"}],"messages":[{"role":"user","content":[{"type":"document","source":null},{"type":"image","source":{"type":"base64"}}]}],"max_tokens":"x","temperature":"hot","stop":[1,null],"thinking":1,"metadata":3}`,
	`{"choices":[null,{"message":null},{"delta":{"tool_calls":[null,{"index":"x","function":null}]}}],"usage":{"prompt_tokens":"x","prompt_tokens_details":[]}}`,
	`{"choices":{"a":1},"usage":[],"error":[]}`, `{"error":{"message":1,"code":{}}}`, `{"error":"x"}`,
	`{"type":"content_block_delta","index":"x","delta":{"type":"text_delta","text":1}}`,
	`{"type":"content_block_start","index":-1,"content_block":{"type":"tool_use","input":[1]}}`,
	`{"type":"message_start","message":{"usage":{"input_tokens":1e99}}}`, `{"type":"message_delta","delta":null,"usage":null}`,
	`{"content":[null,{"type":"text","text":1},{"type":"tool_use","input":"x"}],"usage":{"input_tokens":-5}}`,
	oaTextBody, anTextBody, deepseekStream[1], deepseekStream[7], openaiToolStream[2], anthropicFullStream[0], anthropicFullStream[11],
}

func drain(s core.Stream) {
	for i := 0; i < 1000; i++ {
		if _, err := s.Recv(); err != nil {
			if err != io.EOF {
				_, _ = s.Recv() // errors must be sticky, never panic
			}
			break
		}
	}
	_ = s.Close()
}

// FuzzConverters asserts no entry point panics on arbitrary JSON (or arbitrary bytes), that request converters
// never mutate their input, and that whatever a converter emits is valid JSON.
func FuzzConverters(f *testing.F) {
	for _, s := range fuzzSeeds {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		// Byte-level entry points accept anything.
		for _, format := range []string{core.FormatOpenAI, core.FormatAnthropic} {
			if out, err := AnthropicToOpenAIResponse(data, "m"); err == nil && !json.Valid(out) {
				t.Fatalf("invalid JSON out: %s", out)
			}
			if out, err := OpenAIToAnthropicResponse(data, ""); err == nil && !json.Valid(out) {
				t.Fatalf("invalid JSON out: %s", out)
			}
			UsageFromOpenAI(data)
			UsageFromAnthropic(data)
			ResponseText(format, data)
			if out, _, err := MapResponseTexts(format, data, func(s string) string { return s + "x" }); err == nil && !json.Valid(out) {
				t.Fatalf("invalid JSON out: %s", out)
			}
			ev := core.StreamEvent{Event: "content_block_delta", Data: data}
			DeltaText(format, ev)
			m := NewMeter(format, true, 16)
			m.Observe(ev)
			m.Observe(ev)
			m.Usage()
			_ = m.Text() + m.FinishReason()
			m.StreamError()
			if s, err := SynthesizeStream(format, data, true); err == nil {
				for {
					e, err := s.Recv()
					if err != nil {
						break
					}
					if !json.Valid(e.Data) {
						t.Fatalf("invalid synthesized event: %s", e.Data)
					}
				}
			}
		}
		events := []core.StreamEvent{{Data: data}, {Event: "content_block_start", Data: data}, {Data: data}}
		drain(AnthropicToOpenAIStream(NewSliceStream(events), "", true))
		drain(OpenAIToAnthropicStream(NewSliceStream(events), ""))

		// Map-level entry points take any JSON object.
		body, err := decodeObject(data)
		if err != nil {
			return
		}
		before := string(toJSON(body))
		if out, err := OpenAIToAnthropicRequest(body, 1024); err == nil {
			if toJSON(out) == nil {
				t.Fatal("unencodable request")
			}
			// The converted request must itself be convertible.
			if _, err := AnthropicToOpenAIRequest(out); err != nil {
				t.Fatalf("converted request rejected: %v", err)
			}
		}
		if out, err := AnthropicToOpenAIRequest(body); err == nil && toJSON(out) == nil {
			t.Fatal("unencodable request")
		}
		for _, format := range []string{core.FormatOpenAI, core.FormatAnthropic} {
			MapInputTexts(body, format, func(_, s string) string { return s + "!" })
			InputText(body, format)
			EstimateRequestTokens(body, format)
		}
		if after := string(toJSON(body)); after != before {
			t.Fatalf("input mutated:\nbefore %s\nafter  %s", before, after)
		}
	})
}

func BenchmarkMeterObserve(b *testing.B) {
	for _, bc := range []struct {
		name, format string
		events       []core.StreamEvent
	}{
		{"openai", core.FormatOpenAI, oaEvents(deepseekStream...)},
		{"anthropic", core.FormatAnthropic, anEvents(anthropicFullStream...)},
	} {
		b.Run(bc.name, func(b *testing.B) {
			var bytes int64
			for _, ev := range bc.events {
				bytes += int64(len(ev.Data))
			}
			b.SetBytes(bytes / int64(len(bc.events)))
			b.ReportAllocs()
			m := NewMeter(bc.format, false, 0)
			for i := 0; i < b.N; i++ {
				m.Observe(bc.events[i%len(bc.events)])
			}
		})
	}
}

func BenchmarkDeltaText(b *testing.B) {
	ev := oaEvents(deepseekStream[4])[0]
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		DeltaText(core.FormatOpenAI, ev)
	}
}

func BenchmarkStreamConvert(b *testing.B) {
	b.Run("anthropic_to_openai", func(b *testing.B) {
		events := anEvents(anthropicFullStream...)
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			drain(AnthropicToOpenAIStream(NewSliceStream(events), "", true))
		}
	})
	b.Run("openai_to_anthropic", func(b *testing.B) {
		events := oaEvents(openaiToolStream...)
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			drain(OpenAIToAnthropicStream(NewSliceStream(events), ""))
		}
	})
}
