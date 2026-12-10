package convert

import (
	"io"
	"strconv"
	"sync"

	"stllm/internal/core"
)

func appendInt(b []byte, n int64) []byte { return strconv.AppendInt(b, n, 10) }

// sliceStream is a core.Stream over a fixed list of events.
type sliceStream struct {
	mu     sync.Mutex
	events []core.StreamEvent
	pos    int
	closed bool
}

// NewSliceStream returns a core.Stream over fixed events. Recv yields them in order and then io.EOF;
// after Close it returns io.EOF immediately.
func NewSliceStream(events []core.StreamEvent) core.Stream {
	return &sliceStream{events: events}
}

func (s *sliceStream) Recv() (core.StreamEvent, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.pos >= len(s.events) {
		return core.StreamEvent{}, io.EOF
	}
	ev := s.events[s.pos]
	s.pos++
	return ev, nil
}

func (s *sliceStream) Close() error {
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
	return nil
}

// eventQueue buffers the output events one input event expands to.
type eventQueue struct {
	items []core.StreamEvent
	head  int
}

func (q *eventQueue) push(event string, v any) {
	q.items = append(q.items, core.StreamEvent{Event: event, Data: toJSON(v)})
}

func (q *eventQueue) pop() (core.StreamEvent, bool) {
	if q.head >= len(q.items) {
		return core.StreamEvent{}, false
	}
	ev := q.items[q.head]
	q.items[q.head] = core.StreamEvent{}
	q.head++
	if q.head == len(q.items) {
		q.items, q.head = q.items[:0], 0
	}
	return ev, true
}

// ---- shared wire shapes ----

// anEventIn is the tolerant decoding shape of any Anthropic stream event.
type anEventIn struct {
	Type    string `json:"type"`
	Index   int    `json:"index"`
	Message *struct {
		ID    flexString `json:"id"`
		Model flexString `json:"model"`
		Usage *anUsageIn `json:"usage"`
	} `json:"message"`
	ContentBlock *struct {
		Type     string     `json:"type"`
		Text     flexString `json:"text"`
		Thinking flexString `json:"thinking"`
		ID       flexString `json:"id"`
		Name     flexString `json:"name"`
		Input    flexArgs   `json:"input"`
	} `json:"content_block"`
	Delta *struct {
		Type        string     `json:"type"`
		Text        flexString `json:"text"`
		Thinking    flexString `json:"thinking"`
		PartialJSON flexString `json:"partial_json"`
		StopReason  flexString `json:"stop_reason"`
	} `json:"delta"`
	Usage *anUsageIn `json:"usage"`
	Error *struct {
		Type    flexString `json:"type"`
		Message flexString `json:"message"`
	} `json:"error"`
}

// oaChunkIn is the tolerant decoding shape of an OpenAI chat.completion.chunk.
type oaChunkIn struct {
	ID      flexString `json:"id"`
	Model   flexString `json:"model"`
	Choices []struct {
		Index        num        `json:"index"`
		Delta        *oaDeltaIn `json:"delta"`
		FinishReason flexString `json:"finish_reason"`
	} `json:"choices"`
	Usage *oaUsageIn `json:"usage"`
	Error *oaErrorIn `json:"error"`
}

type oaDeltaIn struct {
	Content          flexString     `json:"content"`
	ReasoningContent flexString     `json:"reasoning_content"`
	Reasoning        flexString     `json:"reasoning"`
	ToolCalls        []oaToolCallIn `json:"tool_calls"`
}

func (d *oaDeltaIn) reasoning() string {
	if d.ReasoningContent != "" {
		return string(d.ReasoningContent)
	}
	return string(d.Reasoning)
}

type oaToolCallIn struct {
	Index    *num       `json:"index"`
	ID       flexString `json:"id"`
	Function struct {
		Name      flexString `json:"name"`
		Arguments flexArgs   `json:"arguments"`
	} `json:"function"`
}

// oaErrorIn decodes {"error": {...}} where code may be a string or a number, or the error a bare string.
type oaErrorIn struct {
	Message string
	Type    string
	Code    string
}

func (e *oaErrorIn) UnmarshalJSON(b []byte) error {
	if len(b) == 0 {
		return nil
	}
	if b[0] == '"' {
		var s flexString
		_ = s.UnmarshalJSON(b)
		e.Message = string(s)
		return nil
	}
	var raw struct {
		Message flexString `json:"message"`
		Type    flexString `json:"type"`
		Code    rawScalar  `json:"code"`
	}
	if err := lenientUnmarshal(b, &raw); err != nil {
		return err
	}
	e.Message, e.Type, e.Code = string(raw.Message), string(raw.Type), string(raw.Code)
	return nil
}

func (e *oaErrorIn) toCore() *core.Error { return inBandError(e.Type, e.Code, e.Message) }

// rawScalar keeps a JSON string or number as text.
type rawScalar string

func (r *rawScalar) UnmarshalJSON(b []byte) error {
	if len(b) == 0 || b[0] == 'n' || b[0] == '{' || b[0] == '[' {
		return nil
	}
	if b[0] == '"' {
		var s flexString
		if err := s.UnmarshalJSON(b); err != nil {
			return err
		}
		*r = rawScalar(s)
		return nil
	}
	*r = rawScalar(b)
	return nil
}

// OpenAI chunk output shapes.
type oaChunkOut struct {
	ID      string        `json:"id"`
	Object  string        `json:"object"`
	Created int64         `json:"created"`
	Model   string        `json:"model"`
	Choices []oaChoiceOut `json:"choices"`
	Usage   *oaUsageOut   `json:"usage,omitempty"`
}

type oaChoiceOut struct {
	Index        int        `json:"index"`
	Delta        oaDeltaOut `json:"delta"`
	FinishReason *string    `json:"finish_reason"`
}

type oaDeltaOut struct {
	Role             string          `json:"role,omitempty"`
	Content          *string         `json:"content,omitempty"`
	ReasoningContent *string         `json:"reasoning_content,omitempty"`
	ToolCalls        []oaToolCallOut `json:"tool_calls,omitempty"`
}

type oaToolCallOut struct {
	Index    int       `json:"index"`
	ID       string    `json:"id,omitempty"`
	Type     string    `json:"type,omitempty"`
	Function oaFuncOut `json:"function"`
}

type oaFuncOut struct {
	Name      string `json:"name,omitempty"`
	Arguments string `json:"arguments"`
}

// Anthropic event output shapes.
type anBlockDeltaOut struct {
	Type  string     `json:"type"`
	Index int        `json:"index"`
	Delta anDeltaOut `json:"delta"`
}

type anDeltaOut struct {
	Type        string  `json:"type"`
	Text        *string `json:"text,omitempty"`
	Thinking    *string `json:"thinking,omitempty"`
	PartialJSON *string `json:"partial_json,omitempty"`
	Signature   *string `json:"signature,omitempty"`
}

type anBlockStartOut struct {
	Type         string `json:"type"`
	Index        int    `json:"index"`
	ContentBlock any    `json:"content_block"`
}

type anBlockStopOut struct {
	Type  string `json:"type"`
	Index int    `json:"index"`
}

type anMessageDeltaOut struct {
	Type  string `json:"type"`
	Delta struct {
		StopReason   string  `json:"stop_reason"`
		StopSequence *string `json:"stop_sequence"`
	} `json:"delta"`
	Usage anUsageOut `json:"usage"`
}

type anTypeOnly struct {
	Type string `json:"type"`
}
