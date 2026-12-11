package guardrail

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"stllm/internal/config"
	"stllm/internal/guardrail/rulelang"
)

// custom_code: a guardrail whose rule the administrator writes (LiteLLM's custom_code guardrail). The rule
// is a program in a small, sandboxed subset of Python — see package rulelang for the language, what it
// refuses and its limits; no general-purpose interpreter is embedded and the program has no I/O.
//
//	def apply_guardrail(inputs, request_data, input_type):
//	    for text in inputs["texts"]:
//	        if regex_match(text, r"(?i)internal[- ]only"):
//	            return block("内部资料不得发送给模型")
//	    return allow()
//
// How the engine runs it (differences from LiteLLM are deliberate and listed in the README):
//
//   - once per text the gateway checks (a message, a tool result, the model's output), like every other
//     content guardrail here: inputs["texts"] holds that one text and inputs["structured_messages"] one
//     message {"role", "content"} telling where it came from. LiteLLM hands over all texts of a request at
//     once.
//   - request_data: model, user_id, team_id, end_user_id, key_alias, team_alias, metadata (the request's
//     metadata object); inputs["tools"]: the tools the request declares (name, type). Tool calls are judged
//     by the tool_permission guardrail, not here: inputs["tool_calls"] is always empty.
//   - block(reason): on a request the caller gets a normal completion whose text is the reason and the model
//     is never called (LiteLLM's behaviour); on model output, and on surfaces that cannot carry such a reply,
//     an HTTP 400 with the reason.
//   - modify(texts=[...]): the text is replaced (counted as one masking). flag(reason): recorded, not acted on.
//   - any failure of the program — a runtime error, the step, time or memory limit, an input larger than
//     the limit — blocks (fail closed) unless the guardrail's action is log. With action log nothing is ever
//     blocked or rewritten: the decision is only recorded.
//   - on streamed output the response is held back and judged as a whole (Set.HoldsOutput).
type customCode struct {
	prog *rulelang.Program
}

const (
	catCustomCode      = "custom_code"
	catCustomCodeFlag  = "custom_code_flag"
	catCustomCodeError = "custom_code_error"

	customCodeMaxTimeout = 2 * time.Second
	customCodeMaxSteps   = 5_000_000
)

func newCustomCode(c *config.GuardrailCustomCode, act action) (*customCode, error) {
	if act == actMask {
		return nil, errors.New("custom_code 不支持 action: mask: 是否改写文本由规则自身通过 modify() 决定, 可选 block、log")
	}
	src := c.CustomCode
	if c.CustomCodeFile != "" {
		if src != "" {
			return nil, errors.New("custom_code 与 custom_code_file 不能同时设置")
		}
		lim := rulelang.DefaultLimits().MaxSourceSize
		b, err := os.ReadFile(c.CustomCodeFile)
		if err != nil {
			return nil, fmt.Errorf("无法读取 custom_code_file: %w", err)
		}
		if len(b) > lim {
			return nil, fmt.Errorf("custom_code_file 超过 %d 字节", lim)
		}
		src = string(b)
	}
	if src == "" {
		return nil, errors.New("custom_code 不能为空 (需要定义 apply_guardrail(inputs, request_data, input_type))")
	}
	lim := rulelang.DefaultLimits()
	if t := c.CustomCodeTimeout.D(); t != 0 {
		if t < time.Millisecond || t > customCodeMaxTimeout {
			return nil, fmt.Errorf("custom_code_timeout 必须在 1ms 到 %s 之间", customCodeMaxTimeout)
		}
		lim.Timeout = t
	}
	if n := c.CustomCodeMaxSteps; n != 0 {
		if n < 100 || n > customCodeMaxSteps {
			return nil, fmt.Errorf("custom_code_max_steps 必须在 100 到 %d 之间", customCodeMaxSteps)
		}
		lim.MaxSteps = n
	}
	prog, err := rulelang.Compile(src, lim)
	if err != nil {
		return nil, fmt.Errorf("custom_code 无法编译 (Syntax error in custom code): %w", err)
	}
	return &customCode{prog: prog}, nil
}

// RequestInfo is what a custom_code rule may read about the request besides the text being checked. The
// server attaches it to the context of the checks (WithRequestInfo) when the selected set needs it.
type RequestInfo struct {
	Model                                          string
	UserID, TeamID, TeamAlias, KeyAlias, EndUserID string
	Metadata                                       map[string]any
	Tools                                          []ToolRef // declared tools: name and type are exposed
}

type requestInfoKey struct{}

// WithRequestInfo returns a context carrying the request's facts for custom_code rules.
func WithRequestInfo(ctx context.Context, ri *RequestInfo) context.Context {
	if ri == nil {
		return ctx
	}
	return context.WithValue(ctx, requestInfoKey{}, ri)
}

// NeedsRequestInfo reports whether a guardrail of the set reads RequestInfo.
func (s *Set) NeedsRequestInfo() bool {
	if s == nil {
		return false
	}
	for _, list := range [][]*guard{s.in, s.out} {
		for _, g := range list {
			if g.typ == typCustomCode {
				return true
			}
		}
	}
	return false
}

func roleOfOrigin(o Origin, stage string) string {
	switch o {
	case OriginSystem:
		return "system"
	case OriginAssistant, OriginModel:
		return "assistant"
	case OriginTool, OriginDocument, OriginTranscript:
		return "tool"
	case OriginUser:
		return "user"
	}
	if stage == stageOutput {
		return "assistant"
	}
	return "user"
}

// runCustomCode evaluates the rule over one text and folds the outcome into v. canRewrite is false where a
// modified text cannot be applied (a stream that was not held back).
func (g *guard) runCustomCode(ctx context.Context, stage, text string, v *Verdict, canRewrite bool) (string, bool) {
	if ctx == nil {
		ctx = context.Background()
	}
	in := rulelang.Input{Texts: []string{text}, InputType: "request",
		Messages: []rulelang.Message{{Role: roleOfOrigin(originOf(ctx), stage), Content: text}}}
	if stage == stageOutput {
		in.InputType = "response"
	}
	if ri, _ := ctx.Value(requestInfoKey{}).(*RequestInfo); ri != nil {
		in.Model, in.UserID, in.TeamID, in.TeamAlias, in.KeyAlias, in.EndUserID = ri.Model, ri.UserID, ri.TeamID, ri.TeamAlias, ri.KeyAlias, ri.EndUserID
		in.Metadata = ri.Metadata
		if stage == stageInput && len(ri.Tools) > 0 {
			in.Tools = make([]rulelang.Tool, 0, len(ri.Tools))
			for i := range ri.Tools {
				in.Tools = append(in.Tools, rulelang.Tool{Name: ri.Tools[i].Name, Type: ri.Tools[i].Type})
			}
		}
	}
	res, err := g.cc.prog.Run(ctx, &in)
	if err != nil {
		v.addHit(Hit{Guardrail: g.name, Category: catCustomCodeError})
		if g.action == actLog {
			return text, false
		}
		subject := "请求"
		if stage == stageOutput {
			subject = "响应"
		}
		// The error text of a rule is for its author (logs, the test box), not for callers.
		v.block(g, stage, catCustomCodeError, "自定义护栏规则执行失败, "+subject+"已被拦截 (Custom code guardrail execution failed)")
		return text, true
	}
	switch res.Action {
	case rulelang.Block:
		v.addHit(Hit{Guardrail: g.name, Category: catCustomCode})
		if g.action == actLog {
			return text, false
		}
		v.block(g, stage, catCustomCode, res.Reason)
		v.Reply = stage == stageInput
		return text, true
	case rulelang.Flag:
		v.addHit(Hit{Guardrail: g.name, Category: catCustomCodeFlag})
	case rulelang.Modify:
		if g.action == actLog || len(res.Texts) != 1 || res.Texts[0] == text {
			return text, false
		}
		if !canRewrite {
			v.addHit(Hit{Guardrail: g.name, Category: catCustomCode})
			v.block(g, stage, catCustomCode, "")
			return text, true
		}
		v.Masked++
		return res.Texts[0], false
	}
	return text, false
}

// CustomCodeTrial is the outcome of trying a rule on a text (the console's test box).
type CustomCodeTrial struct {
	Action        string         `json:"action"` // allow | block | flag | modify
	Reason        string         `json:"reason,omitempty"`
	DetectionInfo map[string]any `json:"detection_info,omitempty"`
	Texts         []string       `json:"texts,omitempty"`
	Steps         int            `json:"steps"`
	DurationMs    float64        `json:"duration_ms"`
	Error         string         `json:"error,omitempty"` // a runtime error or an exceeded limit
}

// TryCustomCode compiles src and runs it once over in, with the default limits. A compile error is returned
// as an error (with line and column); a runtime failure is reported in the trial.
func TryCustomCode(ctx context.Context, src string, in *rulelang.Input) (*CustomCodeTrial, error) {
	prog, err := rulelang.Compile(src, rulelang.DefaultLimits())
	if err != nil {
		return nil, err
	}
	t0 := time.Now()
	res, rerr := prog.Run(ctx, in)
	out := &CustomCodeTrial{Action: res.Action.String(), Reason: res.Reason, DetectionInfo: res.DetectionInfo, Texts: res.Texts,
		Steps: res.Steps, DurationMs: float64(time.Since(t0).Microseconds()) / 1000}
	if rerr != nil {
		out.Action, out.Error = "error", rerr.Error()
	}
	return out, nil
}
