package server

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/http"

	"stllm/internal/convert"
	"stllm/internal/core"
)

// Held streams. Some output guardrails judge complete texts only (bedrock, custom_code; see
// guardrail.Set.HoldsOutput): a verdict on a prefix would be wrong, and one that arrives after the text was
// delivered protects nothing. For a caller under such a guardrail a streamed response is read from the
// upstream to its end, checked like a non-streamed one (every output guardrail, in order, masking included),
// and only then delivered:
//
//   - blocked: the client gets an ordinary HTTP 400 and none of the model's text (the upstream call ran and
//     is billed);
//   - passed unchanged: the buffered events are replayed as they came;
//   - rewritten by a mask: a text-only chat stream is re-synthesized from the masked text; a stream that also
//     carries tool calls, and any /v1/responses stream, cannot be rewritten faithfully and is blocked instead.
//
// The price is time to first byte: nothing reaches the client before the model has finished. The buffer is
// bounded; a response beyond the bound is refused rather than delivered unchecked.

const (
	maxHeldBytes  = 8 << 20
	maxHeldEvents = 200000
)

type heldStream struct {
	st   *state
	src  core.Stream
	text func(core.StreamEvent) string
	// rewriteFormat is the chat wire format of the events ("" when the stream cannot be re-synthesized).
	rewriteFormat string

	buf   []core.StreamEvent
	pos   int
	ready bool
	tail  error // what follows the buffered events: io.EOF or the upstream's error
}

func (h *heldStream) Close() error { return h.src.Close() }

func (h *heldStream) Recv() (core.StreamEvent, error) {
	if !h.ready {
		if err := h.fill(); err != nil {
			return core.StreamEvent{}, err
		}
		h.ready = true
	}
	if h.pos < len(h.buf) {
		ev := h.buf[h.pos]
		h.buf[h.pos] = core.StreamEvent{}
		h.pos++
		return ev, nil
	}
	return core.StreamEvent{}, h.tail
}

func (h *heldStream) refuse(guardrailName, msg string) error {
	st := h.st
	st.a.metrics.GuardrailEvent(guardrailName, "block")
	st.log.Status = "blocked"
	h.buf = nil
	return core.NewError(http.StatusBadRequest, core.CodeContentPolicy, msg)
}

func (h *heldStream) fill() error {
	st := h.st
	var text bytes.Buffer
	size := 0
	for {
		ev, err := h.src.Recv()
		if err != nil {
			h.tail = err
			break
		}
		size += len(ev.Data) + len(ev.Event)
		if size > maxHeldBytes || len(h.buf) >= maxHeldEvents {
			return h.refuse("held_output", fmt.Sprintf(
				"模型输出超过了输出护栏可检查的上限 (%d MiB), 已被拦截 (Content blocked: response too large to inspect)", maxHeldBytes>>20))
		}
		ev.Data = bytes.Clone(ev.Data) // a source may reuse its buffer between events
		h.buf = append(h.buf, ev)
		text.WriteString(h.text(ev))
	}
	if !errors.Is(h.tail, io.EOF) && st.log.Status == "blocked" {
		// The tool-call gate refused the stream: its error is the answer, whatever text came before.
		h.buf = nil
		return h.tail
	}
	full := text.String()
	t0 := st.tr.now()
	masked, v := st.guards.CheckOutputRec(st.r.Context(), full, st.gr.rec)
	st.tr.guard("output", t0, &v)
	st.noteVerdict(v)
	if v.Blocked {
		st.a.alerter.Notify(core.Alert{
			Type: "guardrail", Level: "warn", Title: "内容护栏拦截了一次响应",
			Body:      fmt.Sprintf("护栏: %s\n类别: %s\n密钥: %s\n模型: %s", v.Guardrail, v.Category, st.log.KeyAlias, st.group),
			DedupeKey: "guardrail:" + v.Guardrail + ":" + st.log.KeyHash,
		})
		return h.refuse(v.Guardrail, guardBlockMessage(v, "模型输出触发了内容安全策略, 已被拦截"))
	}
	if masked == full {
		return nil
	}
	// A guardrail rewrote the text: the buffered events no longer say what may be delivered.
	const cannot = "模型输出需要脱敏, 但该流式响应无法改写, 已被拦截 (Content blocked: the streamed response could not be rewritten after masking)"
	if h.rewriteFormat == "" || !errors.Is(h.tail, io.EOF) {
		return h.refuse("held_output", cannot)
	}
	meter := convert.NewMeter(h.rewriteFormat, true, maxHeldBytes)
	for _, ev := range h.buf {
		meter.Observe(ev)
	}
	if meter.OutputChars() > len(meter.Text()) || meter.StreamError() != nil { // tool calls or other non-text output
		return h.refuse("held_output", cannot)
	}
	usage, _ := meter.Usage()
	body := synthesizeCompletion(h.rewriteFormat, st.model, masked, meter.FinishReason(), usage)
	if body == nil {
		return h.refuse("held_output", cannot)
	}
	s, err := convert.SynthesizeStream(h.rewriteFormat, body, true)
	if err != nil {
		return h.refuse("held_output", cannot)
	}
	defer s.Close()
	h.buf = h.buf[:0]
	for {
		ev, rerr := s.Recv()
		if rerr != nil {
			break
		}
		ev.Data = bytes.Clone(ev.Data)
		h.buf = append(h.buf, ev)
	}
	return nil
}

// holdStream wraps a client-format stream when an output guardrail of the request needs the complete
// output; otherwise it returns s itself. It sets st.gr.held: the caller then must not run a StreamChecker
// over the replayed events as well.
func (st *state) holdStream(s core.Stream) core.Stream {
	if !st.guards.HoldsOutput() {
		return s
	}
	h := &heldStream{st: st, src: s}
	switch {
	case st.endpoint == core.EndpointResponses:
		h.text = convert.ResponsesDeltaText
	case st.format == core.FormatAnthropic:
		h.text = func(ev core.StreamEvent) string { return convert.DeltaText(core.FormatAnthropic, ev) }
		h.rewriteFormat = core.FormatAnthropic
	default: // OpenAI chat chunks (also what the Google-native surface converts from)
		h.text = func(ev core.StreamEvent) string { return convert.DeltaText(core.FormatOpenAI, ev) }
		h.rewriteFormat = core.FormatOpenAI
	}
	st.gr.held = true
	return h
}
