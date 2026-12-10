package guardrail

import "context"

// Origin says where a checked text came from. It travels in the context (WithOrigin) so that callers
// that know the source of a text — a user turn, a tool result, an uploaded document — can say so without
// a change to the check signatures. Guardrails that do not care (pii, keyword, regex, webhook, the
// third-party providers) ignore it; prompt_injection uses it to pick what to scan and how strictly:
// an instruction aimed at the assistant inside a tool result or a document is the signature of an
// indirect injection, while the same words typed by the user are usually just the user's request.
type Origin uint8

const (
	OriginUnknown    Origin = iota // not stated by the caller: treated as user-supplied input
	OriginUser                     // a user turn
	OriginSystem                   // the system prompt (the operator's own instructions)
	OriginAssistant                // an earlier assistant turn replayed in the request
	OriginTool                     // a tool / function result, an MCP tool result, prompt or resource
	OriginDocument                 // the text of an attached file
	OriginTranscript               // text transcribed from audio
	OriginModel                    // model output
	originCount
)

var originNames = [originCount]string{"unknown", "user", "system", "assistant", "tool", "document", "transcript", "model"}

func (o Origin) String() string {
	if o < originCount {
		return originNames[o]
	}
	return "unknown"
}

// OriginOfRole maps a chat message role to an Origin ("function" and "developer" are OpenAI's names
// for tool results and for operator instructions).
func OriginOfRole(role string) Origin {
	switch role {
	case "user":
		return OriginUser
	case "system", "developer":
		return OriginSystem
	case "assistant", "model":
		return OriginAssistant
	case "tool", "function":
		return OriginTool
	}
	return OriginUnknown
}

type originKey struct{}

// WithOrigin returns a context that tells the guardrails where the text about to be checked came from.
func WithOrigin(ctx context.Context, o Origin) context.Context {
	if o == OriginUnknown {
		return ctx
	}
	return context.WithValue(ctx, originKey{}, o)
}

func originOf(ctx context.Context) Origin {
	o, _ := ctx.Value(originKey{}).(Origin)
	return o
}

// CheckInputFrom is CheckInput for a text of known origin.
func (s *Set) CheckInputFrom(ctx context.Context, o Origin, text string) (string, Verdict) {
	return s.CheckInput(WithOrigin(ctx, o), text)
}

// HasToolResultChecks reports whether CheckToolResult would inspect anything.
func (s *Set) HasToolResultChecks() bool { return s != nil && (len(s.out) > 0 || len(s.inj) > 0) }

// CheckToolResult checks content that an external source hands to the model through the gateway — an MCP
// tool result, prompt or resource, a transcript. It runs the output-stage guardrails (as CheckOutput
// does) and then every prompt_injection guardrail of the set whose sources include o, whatever its
// stage: such content is output of a tool and at the same time input of the model's next turn.
func (s *Set) CheckToolResult(ctx context.Context, o Origin, text string) (string, Verdict) {
	if s == nil || text == "" {
		return text, Verdict{}
	}
	ctx = WithOrigin(ctx, o)
	out, v := s.CheckOutput(ctx, text)
	if v.Blocked || len(s.inj) == 0 {
		return out, v
	}
	for _, g := range s.inj {
		if g.output {
			continue // already ran as an output-stage guardrail
		}
		if g.runInjection(ctx, stageOutput, out, &v) {
			break
		}
	}
	return out, v
}
