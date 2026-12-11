package prompt

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// Integration names (LiteLLM: SupportedPromptIntegrations).
const (
	IntegrationDotprompt = "dotprompt"
	IntegrationMessages  = "messages" // a list of role + content templates, stored in the registry
	IntegrationGeneric   = "generic_prompt_management"
)

const (
	maxFrontmatterBytes = 32 << 10
	maxParamsBytes      = 64 << 10
	maxModelBytes       = 256
	maxSchemaFields     = 256
)

// allowedParams are the request parameters a prompt may set. LiteLLM forwards every frontmatter key that is
// not model / input / output into the request; here the set is closed, so a prompt can tune the model call
// but cannot carry gateway controls (metadata, user, guardrails, api_base, mock responses, …), cannot change
// how the response is framed (stream) and cannot replace the conversation (messages, input, system).
var allowedParams = map[string]bool{
	"temperature": true, "top_p": true, "top_k": true, "max_tokens": true, "max_completion_tokens": true,
	"max_output_tokens": true, "frequency_penalty": true, "presence_penalty": true, "stop": true,
	"stop_sequences": true, "seed": true, "n": true, "logit_bias": true, "logprobs": true, "top_logprobs": true,
	"response_format": true, "reasoning_effort": true, "reasoning": true, "thinking": true, "verbosity": true,
	"text": true, "tools": true, "tool_choice": true, "parallel_tool_calls": true,
}

// AllowedParams lists the request parameters a prompt may set, sorted.
func AllowedParams() []string {
	out := make([]string, 0, len(allowedParams))
	for k := range allowedParams {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// CheckParams validates the default parameters of a prompt.
func CheckParams(params map[string]any) error {
	for k := range params {
		if !allowedParams[k] {
			return syntaxErr("a prompt cannot set the request parameter %q (allowed: %s)", clip(k), strings.Join(AllowedParams(), ", "))
		}
	}
	if len(params) > 0 {
		b, err := json.Marshal(params)
		if err != nil {
			return syntaxErr("the prompt's parameters are not JSON values")
		}
		if len(b) > maxParamsBytes {
			return limitErr("the prompt's parameters are larger than %d bytes", maxParamsBytes)
		}
	}
	return nil
}

var roles = map[string]bool{"system": true, "developer": true, "user": true, "assistant": true}

// MessageDef is one message of the messages form: a role and a content template.
type MessageDef struct {
	Role    string
	Content string
}

type msgTemplate struct {
	role string
	t    *Template
}

type schema struct {
	types    map[string]string // variable -> canonical type ("" = any)
	optional map[string]bool
	required []string
	defaults map[string]any
}

// Spec is a compiled prompt: message templates, an optional model and default parameters. It is immutable
// and safe for concurrent use.
type Spec struct {
	Integration string
	// Model is the model the prompt pins ("" = none).
	Model string
	// Params are the request parameters the prompt sets. Read-only: copy before handing them to a request.
	Params map[string]any
	// Content and Metadata are the dotprompt body and frontmatter as stored (nil for the other forms).
	Content  string
	Metadata map[string]any

	text   *Template     // dotprompt text form: one template split at role markers
	msgs   []msgTemplate // messages form
	schema *schema
	vars   []string
}

// Variables lists the variables the prompt reads, in order of first use.
func (s *Spec) Variables() []string { return append([]string(nil), s.vars...) }

// SplitFrontmatter splits a .prompt document into its YAML frontmatter and its body, as LiteLLM does: the
// document starts with a "---" line, the frontmatter ends at the next "---" line. Without frontmatter the
// whole document is the body.
func SplitFrontmatter(content string) (meta map[string]any, body string, err error) {
	if len(content) > MaxTemplateBytes {
		return nil, "", limitErr("the prompt is larger than %d bytes", MaxTemplateBytes)
	}
	first, rest, ok := strings.Cut(content, "\n")
	if !ok || strings.TrimRight(first, " \t\r") != "---" {
		return map[string]any{}, content, nil
	}
	for off := 0; off <= len(rest); {
		line, after, more := strings.Cut(rest[off:], "\n")
		if strings.TrimRight(line, " \t\r") == "---" {
			if meta, err = parseFrontmatter(rest[:off]); err != nil {
				return nil, "", err
			}
			return meta, after, nil
		}
		if !more {
			break
		}
		off += len(line) + 1
	}
	return map[string]any{}, content, nil // an opening line that is never closed: no frontmatter
}

func parseFrontmatter(src string) (map[string]any, error) {
	if len(src) > maxFrontmatterBytes {
		return nil, limitErr("the prompt's frontmatter is larger than %d bytes", maxFrontmatterBytes)
	}
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(src), &doc); err != nil {
		return nil, syntaxErr("invalid YAML frontmatter")
	}
	if doc.Kind == 0 { // empty
		return map[string]any{}, nil
	}
	n := 0
	if err := checkYAML(&doc, 0, &n); err != nil {
		return nil, err
	}
	var raw any
	if err := doc.Decode(&raw); err != nil {
		return nil, syntaxErr("invalid YAML frontmatter")
	}
	if raw == nil {
		return map[string]any{}, nil
	}
	v, err := jsonValue(raw, 0)
	if err != nil {
		return nil, err
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, syntaxErr("the prompt's frontmatter must be a YAML mapping")
	}
	return m, nil
}

// checkYAML refuses anchors, aliases and merges (no legitimate use here, and the classic way to make a small
// document expand into a huge one) and bounds depth and size.
func checkYAML(n *yaml.Node, depth int, count *int) error {
	*count++
	if *count > 4096 || depth > MaxVariableDepth+2 {
		return limitErr("the prompt's frontmatter is too large or too deeply nested")
	}
	if n.Kind == yaml.AliasNode || n.Anchor != "" || n.Tag == "!!merge" {
		return syntaxErr("YAML anchors and aliases are not allowed in a prompt's frontmatter")
	}
	for _, c := range n.Content {
		if err := checkYAML(c, depth+1, count); err != nil {
			return err
		}
	}
	return nil
}

// jsonValue converts a decoded YAML value into the JSON data model.
func jsonValue(v any, depth int) (any, error) {
	if depth > MaxVariableDepth+2 {
		return nil, limitErr("the prompt's frontmatter is too deeply nested")
	}
	switch t := v.(type) {
	case nil, bool, string, float64, int, int64:
		if f, ok := t.(float64); ok && (math.IsNaN(f) || math.IsInf(f, 0)) {
			return nil, syntaxErr("the prompt's frontmatter contains a number JSON cannot express")
		}
		return t, nil
	case uint64:
		return float64(t), nil
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, c := range t {
			cv, err := jsonValue(c, depth+1)
			if err != nil {
				return nil, err
			}
			out[k] = cv
		}
		return out, nil
	case map[any]any:
		return nil, syntaxErr("the keys of the prompt's frontmatter must be strings")
	case []any:
		out := make([]any, len(t))
		for i, c := range t {
			cv, err := jsonValue(c, depth+1)
			if err != nil {
				return nil, err
			}
			out[i] = cv
		}
		return out, nil
	}
	return nil, syntaxErr("the prompt's frontmatter contains a value that is not a string, number, boolean, list or mapping")
}

// ParseDotprompt compiles a .prompt document (frontmatter + body).
func ParseDotprompt(content string) (*Spec, error) {
	meta, body, err := SplitFrontmatter(content)
	if err != nil {
		return nil, err
	}
	return NewDotprompt(strings.TrimSpace(body), meta)
}

// NewDotprompt compiles a dotprompt body with its metadata (the frontmatter, or LiteLLM's prompt_data
// {"content", "metadata"}): model, input.schema, input.default, output (accepted, not used), and every other
// key is a request parameter.
func NewDotprompt(body string, meta map[string]any) (*Spec, error) {
	s := &Spec{Integration: IntegrationDotprompt, Content: body, Metadata: meta}
	t, err := Parse(body, Options{})
	if err != nil {
		return nil, err
	}
	s.text, s.vars = t, t.Variables()
	params := map[string]any{}
	for k, v := range meta {
		switch k {
		case "model":
			m, ok := v.(string)
			if !ok {
				return nil, syntaxErr("the prompt's model must be a string")
			}
			s.Model = strings.TrimSpace(m)
		case "input":
			if s.schema, err = parseSchema(v); err != nil {
				return nil, err
			}
		case "output":
		default:
			if v != nil {
				params[k] = v
			}
		}
	}
	return s.finish(params)
}

// NewMessages compiles the messages form: every content is a template of its own; the list fixes the
// structure, so no role markers are read.
func NewMessages(msgs []MessageDef, model string, params map[string]any, input any, opt Options) (*Spec, error) {
	s := &Spec{Integration: IntegrationMessages, Model: strings.TrimSpace(model)}
	if len(msgs) > MaxMessages {
		return nil, limitErr("a prompt has at most %d messages", MaxMessages)
	}
	total := 0
	seen := map[string]bool{}
	for i, m := range msgs {
		if !roles[m.Role] {
			return nil, syntaxErr("message %d: role must be system, developer, user or assistant", i)
		}
		total += len(m.Content)
		if total > MaxTemplateBytes {
			return nil, limitErr("the prompt is larger than %d bytes", MaxTemplateBytes)
		}
		t, err := Parse(m.Content, opt)
		if err != nil {
			var pe *Error
			if errors.As(err, &pe) {
				return nil, &Error{Kind: pe.Kind, Var: pe.Var, Msg: fmt.Sprintf("message %d: %s", i, pe.Msg)}
			}
			return nil, err
		}
		s.msgs = append(s.msgs, msgTemplate{role: m.Role, t: t})
		for _, v := range t.roots {
			if !seen[v] {
				seen[v] = true
				s.vars = append(s.vars, v)
			}
		}
	}
	if input != nil {
		var err error
		if s.schema, err = parseSchema(input); err != nil {
			return nil, err
		}
	}
	return s.finish(params)
}

func (s *Spec) finish(params map[string]any) (*Spec, error) {
	if len(s.Model) > maxModelBytes {
		return nil, limitErr("the prompt's model name is longer than %d bytes", maxModelBytes)
	}
	if err := CheckParams(params); err != nil {
		return nil, err
	}
	if len(params) > 0 {
		s.Params = params
	}
	return s, nil
}

var schemaTypes = map[string]string{
	"string": "string", "str": "string", "number": "number", "integer": "integer", "int": "integer",
	"float": "number", "boolean": "boolean", "bool": "boolean", "array": "array", "list": "array",
	"object": "object", "dict": "object", "any": "",
}

// parseSchema reads the "input" section: schema (variable -> type, "name?" marks an optional variable) and
// default (variable -> value).
func parseSchema(v any) (*schema, error) {
	in, ok := v.(map[string]any)
	if !ok {
		return nil, syntaxErr("input must be a mapping with schema and/or default")
	}
	sc := &schema{types: map[string]string{}, optional: map[string]bool{}}
	for k, c := range in {
		switch k {
		case "schema":
			fields, ok := c.(map[string]any)
			if !ok {
				return nil, syntaxErr("input.schema must map variable names to types")
			}
			if len(fields) > maxSchemaFields {
				return nil, limitErr("input.schema has more than %d variables", maxSchemaFields)
			}
			for name, typ := range fields {
				opt := strings.HasSuffix(name, "?")
				name = strings.TrimSuffix(name, "?")
				if !validIdent(name) {
					return nil, syntaxErr("input.schema: %q is not a variable name", clip(name))
				}
				canon := ""
				switch t := typ.(type) {
				case string:
					word := strings.ToLower(strings.TrimSpace(t))
					if i := strings.IndexAny(word, ",("); i >= 0 { // "string, the user's name"
						word = strings.TrimSpace(word[:i])
					}
					c, known := schemaTypes[word]
					if !known {
						return nil, syntaxErr("input.schema: unknown type %q for %s (string, number, integer, float, boolean, array, object, any)", clip(word), name)
					}
					canon = c
				case map[string]any:
					canon = "object"
				case []any:
					canon = "array"
				default:
					return nil, syntaxErr("input.schema: the type of %s must be a type name", name)
				}
				sc.types[name] = canon
				if opt {
					sc.optional[name] = true
				} else {
					sc.required = append(sc.required, name)
				}
			}
		case "default":
			d, ok := c.(map[string]any)
			if !ok {
				return nil, syntaxErr("input.default must map variable names to values")
			}
			if err := CheckVariables(d); err != nil {
				return nil, syntaxErr("input.default: %s", err.Error())
			}
			sc.defaults = d
		default:
			return nil, syntaxErr("input: unknown key %q (schema, default)", clip(k))
		}
	}
	sort.Strings(sc.required)
	for name, v := range sc.defaults {
		if err := checkType(name, sc.types[name], v); err != nil {
			return nil, syntaxErr("input.default: %s", err.Error())
		}
	}
	return sc, nil
}

func validIdent(s string) bool {
	if s == "" || len(s) > 128 || keyword(s) {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !identByte(s[i], i == 0) {
			return false
		}
	}
	return true
}

func checkType(name, want string, v any) error {
	ok := true
	switch want {
	case "string":
		_, ok = v.(string)
	case "number":
		_, ok = toFloat(v)
	case "integer":
		var f float64
		if f, ok = toFloat(v); ok {
			ok = f == math.Trunc(f)
		}
	case "boolean":
		_, ok = v.(bool)
	case "array":
		_, ok = v.([]any)
	case "object":
		_, ok = v.(map[string]any)
	}
	if !ok {
		article := "a"
		if want == "array" || want == "object" || want == "integer" {
			article = "an"
		}
		return typeErr(name, article+" "+want)
	}
	return nil
}

// CheckVariables bounds the variables of one request: count, total size, nesting.
func CheckVariables(vars map[string]any) error {
	if len(vars) > MaxVariables {
		return limitErr("more than %d prompt variables", MaxVariables)
	}
	size, nodes := 0, 0
	for k, v := range vars {
		size += len(k)
		if err := measure(v, 1, &size, &nodes); err != nil {
			return err
		}
	}
	return nil
}

func measure(v any, depth int, size, nodes *int) error {
	if depth > MaxVariableDepth {
		return limitErr("prompt variables are nested deeper than %d levels", MaxVariableDepth)
	}
	*nodes++
	switch t := v.(type) {
	case string:
		*size += len(t)
	case json.Number:
		*size += len(t)
	case []any:
		for _, c := range t {
			if err := measure(c, depth+1, size, nodes); err != nil {
				return err
			}
		}
	case map[string]any:
		for k, c := range t {
			*size += len(k)
			if err := measure(c, depth+1, size, nodes); err != nil {
				return err
			}
		}
	case nil, bool, float64, int, int64:
		*size += 8
	default:
		return &Error{Kind: ErrType, Msg: "prompt variables must be JSON values"}
	}
	if *size > MaxVariableBytes {
		return limitErr("prompt variables are larger than %d bytes", MaxVariableBytes)
	}
	if *nodes > MaxVariableNodes {
		return limitErr("prompt variables hold more than %d values", MaxVariableNodes)
	}
	return nil
}

// Render renders the prompt with the variables of a request. Messages whose content renders empty are left
// out. vars is only read.
func (s *Spec) Render(vars map[string]any) ([]Message, error) {
	if err := CheckVariables(vars); err != nil {
		return nil, err
	}
	c := &renderCtx{vars: vars}
	if sc := s.schema; sc != nil {
		c.defaults, c.optional = sc.defaults, sc.optional
		for _, name := range sc.required {
			if v, ok := vars[name]; !ok || v == nil {
				if d, has := sc.defaults[name]; !has || d == nil {
					return nil, missingErr(name)
				}
			}
		}
		for name, want := range sc.types {
			if v, ok := vars[name]; ok && v != nil {
				if err := checkType(name, want, v); err != nil {
					return nil, err
				}
			}
		}
	}
	budget := MaxOutputBytes
	if s.text != nil {
		out := &msgSink{text: textSink{budget: &budget}, lineStart: true}
		c.out = out
		if err := c.run(s.text.nodes); err != nil {
			return nil, err
		}
		if err := out.flush(); err != nil {
			return nil, err
		}
		return out.msgs, nil
	}
	msgs := make([]Message, 0, len(s.msgs))
	for _, m := range s.msgs {
		out := &textSink{budget: &budget}
		c.out, c.scopes = out, c.scopes[:0]
		if err := c.run(m.t.nodes); err != nil {
			return nil, err
		}
		if text := out.b.String(); strings.TrimSpace(text) != "" {
			msgs = append(msgs, Message{Role: m.role, Content: text})
		}
	}
	return msgs, nil
}

// DecodeJSON decodes one JSON value keeping numbers exact (json.Number), and refuses trailing data.
func DecodeJSON(r io.Reader, v any) error {
	dec := json.NewDecoder(r)
	dec.UseNumber()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("unexpected data after the JSON value")
	}
	return nil
}
