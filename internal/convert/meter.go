package convert

import (
	"bytes"
	"strings"
	"unicode/utf8"

	"stllm/internal/core"
)

// Meter observes the events of ONE stream in its wire format and accumulates usage, output size,
// visible text, the finish reason and any in-band error. It is cheap (one tolerant JSON decode per event)
// and not safe for concurrent use.
type Meter struct {
	anthropic   bool
	captureText bool
	maxText     int

	text      strings.Builder
	truncated bool // the cap was hit: Text() stays a strict prefix of the output
	chars     int
	finish    string
	err       *core.Error

	oaUsage    core.Usage
	hasOAUsage bool
	anUsage    anUsageAcc
}

// NewMeter creates a Meter for a stream in the given wire format (core.FormatAnthropic; anything else,
// including azure, is treated as OpenAI). When captureText is set the visible output text is accumulated up to
// maxTextBytes bytes (<= 0 means unlimited), never cutting a UTF-8 sequence.
func NewMeter(format string, captureText bool, maxTextBytes int) *Meter {
	return &Meter{anthropic: isAnthropic(format), captureText: captureText, maxText: maxTextBytes}
}

func (m *Meter) addText(s string) {
	if s == "" {
		return
	}
	m.chars += utf8.RuneCountInString(s)
	if !m.captureText || m.truncated {
		return
	}
	if m.maxText > 0 {
		if room := m.maxText - m.text.Len(); len(s) > room {
			m.truncated = true
			for room > 0 && !utf8.RuneStart(s[room]) {
				room--
			}
			s = s[:room]
		}
	}
	m.text.WriteString(s)
}

func (m *Meter) addHidden(s string) {
	if s != "" {
		m.chars += utf8.RuneCountInString(s)
	}
}

// Observe feeds one stream event. Malformed events are ignored.
func (m *Meter) Observe(ev core.StreamEvent) {
	if m.anthropic {
		m.observeAnthropic(ev)
		return
	}
	var in oaChunkIn
	if lenientUnmarshal(ev.Data, &in) != nil {
		return
	}
	if in.Error != nil {
		if m.err == nil {
			m.err = in.Error.toCore()
		}
		return
	}
	if in.Usage != nil {
		if u := in.Usage.toCore(); !m.hasOAUsage || u.PromptTokens > 0 || u.CompletionTokens > 0 {
			m.oaUsage, m.hasOAUsage = u, true
		}
	}
	for i := range in.Choices {
		c := &in.Choices[i]
		if d := c.Delta; d != nil {
			m.addText(string(d.Content))
			m.addHidden(d.reasoning())
			for j := range d.ToolCalls {
				m.addHidden(string(d.ToolCalls[j].Function.Name))
				m.addHidden(string(d.ToolCalls[j].Function.Arguments))
			}
		}
		if c.FinishReason != "" {
			m.finish = string(c.FinishReason)
		}
	}
}

func (m *Meter) observeAnthropic(ev core.StreamEvent) {
	if ev.Event == "ping" {
		return
	}
	var in anEventIn
	if lenientUnmarshal(ev.Data, &in) != nil {
		return
	}
	typ := in.Type
	if typ == "" {
		typ = ev.Event
	}
	switch typ {
	case "content_block_delta":
		if d := in.Delta; d != nil {
			m.addText(string(d.Text))
			m.addHidden(string(d.Thinking))
			m.addHidden(string(d.PartialJSON))
		}
	case "content_block_start":
		if b := in.ContentBlock; b != nil {
			m.addText(string(b.Text))
			m.addHidden(string(b.Thinking))
			m.addHidden(string(b.Name))
		}
	case "message_start":
		if in.Message != nil {
			m.anUsage.add(in.Message.Usage)
		}
	case "message_delta":
		m.anUsage.add(in.Usage)
		if in.Delta != nil && in.Delta.StopReason != "" {
			m.finish = string(in.Delta.StopReason)
		}
	case "error":
		if m.err == nil {
			var et, msg string
			if in.Error != nil {
				et, msg = string(in.Error.Type), string(in.Error.Message)
			}
			m.err = inBandError(et, "", msg)
		}
	}
}

// Usage returns the usage the upstream reported; ok is false if it never reported any.
func (m *Meter) Usage() (core.Usage, bool) {
	if m.anthropic {
		return m.anUsage.toCore(), m.anUsage.seen
	}
	return m.oaUsage, m.hasOAUsage
}

// Text returns the accumulated visible output text (content, not reasoning), capped at maxTextBytes.
func (m *Meter) Text() string { return m.text.String() }

// OutputChars returns the number of Unicode code points of all output seen: visible text, reasoning,
// tool names and tool-call arguments. Intended for estimating completion tokens when usage is missing.
func (m *Meter) OutputChars() int { return m.chars }

// FinishReason returns the last finish reason seen, in the stream's own vocabulary
// (OpenAI finish_reason or Anthropic stop_reason); "" if none.
func (m *Meter) FinishReason() string { return m.finish }

// StreamError returns the first in-band error event the stream carried, or nil.
func (m *Meter) StreamError() *core.Error { return m.err }

var (
	needleContent   = []byte(`"content"`)
	needleTextDelta = []byte(`"text`)
)

// DeltaText extracts the visible text delta carried by one event ("" if none). Reasoning and tool-call
// arguments are not visible text. Used by output guardrails on the hot path, so events that cannot carry
// text are rejected with a byte scan before any JSON decoding.
func DeltaText(format string, ev core.StreamEvent) string {
	if isAnthropic(format) {
		if !bytes.Contains(ev.Data, needleTextDelta) {
			return ""
		}
		var in anEventIn
		if lenientUnmarshal(ev.Data, &in) != nil {
			return ""
		}
		typ := in.Type
		if typ == "" {
			typ = ev.Event
		}
		switch typ {
		case "content_block_delta":
			if in.Delta != nil && (in.Delta.Type == "text_delta" || in.Delta.Type == "") {
				return string(in.Delta.Text)
			}
		case "content_block_start":
			if in.ContentBlock != nil && in.ContentBlock.Type == "text" {
				return string(in.ContentBlock.Text)
			}
		}
		return ""
	}
	if !bytes.Contains(ev.Data, needleContent) {
		return ""
	}
	var in oaChunkIn
	if lenientUnmarshal(ev.Data, &in) != nil {
		return ""
	}
	switch len(in.Choices) {
	case 0:
		return ""
	case 1:
		if in.Choices[0].Delta == nil {
			return ""
		}
		return string(in.Choices[0].Delta.Content)
	}
	var sb strings.Builder
	for i := range in.Choices {
		if d := in.Choices[i].Delta; d != nil {
			sb.WriteString(string(d.Content))
		}
	}
	return sb.String()
}
