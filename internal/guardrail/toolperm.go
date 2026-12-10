package guardrail

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"stllm/internal/config"
)

// Tool permission (type: tool_permission; LiteLLM's guardrail of the same name).
//
// Ordered allow / deny rules decide which tools a request may declare (stage input) and which tool calls of
// a model are delivered (stage output); MCP tool calls executed by the gateway are tool calls too.
//
//	rules:
//	  - id: allow-weather
//	    tool_name: "get_weather"            # RE2, must match the whole name
//	    decision: allow
//	  - id: bash-read-only
//	    tool_name: "Bash"
//	    decision: allow
//	    allowed_param_patterns: {command: "^(ls|cat) .*"}   # tool calls only
//	default_action: deny                    # deny (default) | allow
//	on_disallowed_action: block             # block (default) | rewrite
//
// Evaluation, as in LiteLLM: rules in order, the first one that applies decides, otherwise default_action.
// A rule applies when tool_name matches the name (for a tool without a name: its type) and tool_type
// matches the type. On a tool CALL a rule with allowed_param_patterns applies only when the arguments
// satisfy the patterns; unparsable or missing arguments deny the call outright. Declared tools carry no
// arguments, so there the rule applies on the name alone.
//
// Deliberately stricter than LiteLLM (fail closed):
//
//   - A DENY rule is also tried against the folded name (case, fullwidth forms, zero-width and other
//     invisible characters removed), so "Shell", "ｓｈｅｌｌ" and "she​ll" are caught by a deny rule for
//     "shell". An ALLOW rule only ever matches the exact name: a look-alike never inherits a permission.
//   - A tool that goes by several names (a name and a type, "namespace.member" and "member", an MCP
//     "<server>-<tool>" and "<tool>") is denied when a deny RULE matches any of them; otherwise it needs
//     an allow from a rule, or the default, for at least one of them.
//   - A DENY rule with allowed_param_patterns applies when, for every path, ANY value matches (LiteLLM:
//     all values), so adding a harmless list element or a duplicate key does not dodge it. An ALLOW rule
//     requires every value of every path to match, duplicate keys included.
//   - A tool definition whose shape is not recognised is denied whatever default_action says.
//
// Limits: names are compared as text — nothing here knows that two differently named tools do the same
// thing, so an allow-list (default_action: deny) is the robust configuration and a deny-list is best
// effort. Folding covers case, width and invisible characters, not homoglyphs or other Unicode
// compatibility forms. Patterns are RE2 (no look-around or back-references, unlike Python's re).

const (
	maxToolRules      = 256
	maxToolPattern    = 1024 // bytes of one regular expression
	maxToolArgsBytes  = 1 << 20
	maxToolArgsDepth  = 32
	maxToolArgsLeaves = 4096
	maxToolNameEcho   = 128
)

// ToolRef is one tool as a request declares it, or one tool call as a model returns it.
type ToolRef struct {
	Name string // "" for a tool identified by its type only (hosted tools)
	Type string // "function", "custom", "mcp", "web_search", ...; "" when unknown
	// Alt lists further names the same tool goes by (see the package rules above).
	Alt []string
	// DenyAlt lists names that can only count against the tool: a deny rule matching one refuses it, an
	// allow rule matching one grants nothing (the bare name of an MCP tool, the name of its server).
	DenyAlt []string
	// Args is the raw JSON of a call's arguments; meaningful only when IsCall.
	Args   string
	IsCall bool
	// Unknown marks a definition whose shape was not recognised: it is always denied.
	Unknown bool
}

func (t *ToolRef) label() string {
	switch {
	case t.Name != "":
		return echoName(t.Name)
	case t.Type != "":
		return echoName(t.Type)
	}
	return "unknown_tool"
}

// echoName renders a caller-chosen tool name for an error message or a log line.
func echoName(s string) string {
	s = strings.ToValidUTF8(s, "?")
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, s)
	return truncateRunes(s, maxToolNameEcho)
}

// ToolDenial is one refused tool.
type ToolDenial struct {
	Index     int    // index into the refs that were checked
	Guardrail string // name of the tool_permission guardrail
	RuleID    string // "" when the default action (or a structural rule) refused it
	Tool      string // name for display
	Message   string // English verdict, e.g. "Tool 'x' denied by rule 'y'"
}

// ToolVerdict is the outcome of checking a list of tools against every tool_permission guardrail of a Set.
type ToolVerdict struct {
	Denied []ToolDenial // at most one entry per ref (the first guardrail that refused it)
	// Block: at least one refusing guardrail has on_disallowed_action block — the request / response must
	// be refused as a whole. Otherwise the denied tools are to be removed (rewrite).
	Block   bool
	Applied []string // names of the guardrails that evaluated at least one tool
}

// Allowed reports whether nothing was refused.
func (v *ToolVerdict) Allowed() bool { return len(v.Denied) == 0 }

// DeniedIndex reports whether refs[i] was refused, and why.
func (v *ToolVerdict) DeniedIndex(i int) (ToolDenial, bool) {
	for _, d := range v.Denied {
		if d.Index == i {
			return d, true
		}
	}
	return ToolDenial{}, false
}

// Error renders the verdict for the client: LiteLLM's wording first ("Violated guardrail policy" plus the
// detection message naming the tool), then the Chinese explanation.
func (v *ToolVerdict) Error() string {
	if len(v.Denied) == 0 {
		return ""
	}
	d := v.Denied[0]
	return "Violated guardrail policy: " + d.Message + " (guardrail " + echoName(d.Guardrail) + ") — 工具权限护栏拒绝了该工具"
}

type toolRule struct {
	id      string
	name    *regexp.Regexp // nil = any
	typ     *regexp.Regexp // nil = any
	allow   bool
	params  []toolParam
	pattern string
}

type toolParam struct {
	path string
	re   *regexp.Regexp
}

type toolPerm struct {
	rules        []toolRule
	defaultAllow bool
	rewrite      bool
	tmpl         string
}

func fullMatch(expr string) (*regexp.Regexp, error) {
	if len(expr) > maxToolPattern {
		return nil, fmt.Errorf("正则表达式超过 %d 字节", maxToolPattern)
	}
	return regexp.Compile(`^(?:` + expr + `)$`)
}

func newToolPerm(c *config.GuardrailToolPermission) (*toolPerm, error) {
	tp := &toolPerm{tmpl: c.ViolationMessageTemplate}
	switch strings.ToLower(strings.TrimSpace(c.DefaultAction)) {
	case "", "deny":
	case "allow":
		tp.defaultAllow = true
	default:
		return nil, fmt.Errorf("不支持的 default_action %q（可选 allow、deny）", c.DefaultAction)
	}
	switch strings.ToLower(strings.TrimSpace(c.OnDisallowedAction)) {
	case "", "block":
	case "rewrite":
		tp.rewrite = true
	default:
		return nil, fmt.Errorf("不支持的 on_disallowed_action %q（可选 block、rewrite）", c.OnDisallowedAction)
	}
	if len(c.Rules) > maxToolRules {
		return nil, fmt.Errorf("规则数量超过上限 %d", maxToolRules)
	}
	if len(c.ViolationMessageTemplate) > 1024 {
		return nil, errors.New("violation_message_template 超过 1024 字节")
	}
	seen := map[string]bool{}
	for i := range c.Rules {
		rc := &c.Rules[i]
		id := strings.TrimSpace(rc.ID)
		if id == "" {
			id = fmt.Sprintf("rule-%d", i+1)
		}
		if seen[id] {
			return nil, fmt.Errorf("规则 id %q 重复", id)
		}
		seen[id] = true
		r := toolRule{id: id}
		name, typ := strings.TrimSpace(rc.ToolName), strings.TrimSpace(rc.ToolType)
		if name == "" && typ == "" {
			return nil, fmt.Errorf("规则 %q: tool_name 与 tool_type 至少填写一个", id)
		}
		var err error
		if name != "" {
			if r.name, err = fullMatch(name); err != nil {
				return nil, fmt.Errorf("规则 %q: tool_name 正则无效: %w", id, err)
			}
		}
		if typ != "" {
			if r.typ, err = fullMatch(typ); err != nil {
				return nil, fmt.Errorf("规则 %q: tool_type 正则无效: %w", id, err)
			}
		}
		switch strings.ToLower(strings.TrimSpace(rc.Decision)) {
		case "allow":
			r.allow = true
		case "deny":
		default:
			return nil, fmt.Errorf("规则 %q: decision 必须是 allow 或 deny", id)
		}
		for _, path := range sortedPaths(rc.AllowedParamPatterns) {
			re, perr := fullMatch(rc.AllowedParamPatterns[path])
			if perr != nil {
				return nil, fmt.Errorf("规则 %q: allowed_param_patterns[%q] 正则无效: %w", id, path, perr)
			}
			if path == "" {
				return nil, fmt.Errorf("规则 %q: allowed_param_patterns 的参数路径不能为空", id)
			}
			r.params = append(r.params, toolParam{path: path, re: re})
		}
		tp.rules = append(tp.rules, r)
	}
	return tp, nil
}

func sortedPaths(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	for i := 1; i < len(out); i++ { // tiny lists: insertion sort keeps this file free of another import
		for j := i; j > 0 && out[j] < out[j-1]; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}

// foldToolName is the comparison form deny rules are also tried against: invisible characters removed,
// fullwidth forms narrowed, lower case.
func foldToolName(s string) string {
	plain := true
	for i := 0; i < len(s); i++ {
		if c := s[i]; c >= utf8.RuneSelf || c < 0x20 || c == 0x7f || (c >= 'A' && c <= 'Z') {
			plain = false
			break
		}
	}
	if plain {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r == utf8.RuneError:
			continue
		case r < utf8.RuneSelf:
			if r < 0x20 || r == 0x7f {
				continue
			}
			if r >= 'A' && r <= 'Z' {
				r += 'a' - 'A'
			}
		default:
			if r = foldRune(r); r < 0 {
				continue
			}
			if unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Mn, r) || unicode.IsControl(r) || unicode.Is(unicode.Zs, r) && r != ' ' {
				continue
			}
			r = unicode.ToLower(r)
		}
		b.WriteRune(r)
	}
	return b.String()
}

var typeVersionSuffix = regexp.MustCompile(`_\d{8}$`)

// typeStem strips the date suffix of a versioned tool type ("bash_20250124" -> "bash").
func typeStem(t string) string { return typeVersionSuffix.ReplaceAllString(t, "") }

func matchAny(re *regexp.Regexp, deny bool, values ...string) bool {
	for _, v := range values {
		if v == "" {
			continue
		}
		if re.MatchString(v) {
			return true
		}
		if deny {
			if f := foldToolName(v); f != v && re.MatchString(f) {
				return true
			}
		}
	}
	return false
}

// matches reports whether the rule's name / type patterns select the tool known as name (may be "") of
// type typ.
func (r *toolRule) matches(name, typ string) bool {
	deny := !r.allow
	stem := typeStem(typ)
	if r.name != nil {
		if name != "" {
			if !matchAny(r.name, deny, name) {
				return false
			}
		} else if !matchAny(r.name, deny, typ, stem) {
			return false
		}
	}
	if r.typ != nil && !matchAny(r.typ, deny, typ, stem) {
		return false
	}
	return true
}

type toolOutcome struct {
	allowed bool
	ruleID  string // "" = default action
	byRule  bool
	msg     string // overriding detail (argument failures)
}

// decide evaluates one name of a tool. args is nil for a declared tool.
func (tp *toolPerm) decide(name, typ string, args *toolArgs) toolOutcome {
	lastFailure := ""
	for i := range tp.rules {
		r := &tp.rules[i]
		if !r.matches(name, typ) {
			continue
		}
		if len(r.params) > 0 && args != nil {
			if args.err != "" {
				return toolOutcome{ruleID: r.id, byRule: true, msg: args.err + " required by rule '" + r.id + "'"}
			}
			ok, why := r.paramsApply(args)
			if !ok {
				if why != "" {
					lastFailure = why
				}
				continue
			}
		}
		return toolOutcome{allowed: r.allow, ruleID: r.id, byRule: true}
	}
	out := toolOutcome{allowed: tp.defaultAllow}
	if !out.allowed {
		out.msg = lastFailure
	}
	return out
}

// paramsApply reports whether the rule's argument patterns select this call.
func (r *toolRule) paramsApply(args *toolArgs) (bool, string) {
	for _, p := range r.params {
		values := args.leaves[p.path]
		if len(values) == 0 {
			return false, "Missing value for path '" + p.path + "' required by rule '" + r.id + "'"
		}
		if r.allow {
			for _, v := range values {
				if !p.re.MatchString(v) {
					return false, "A value for path '" + p.path + "' does not match the pattern allowed by rule '" + r.id + "'"
				}
			}
			continue
		}
		hit := false
		for _, v := range values {
			if p.re.MatchString(v) {
				hit = true
				break
			}
		}
		if !hit {
			return false, ""
		}
	}
	return true, ""
}

// check evaluates one tool under this guardrail.
func (tp *toolPerm) check(t *ToolRef) (allowed bool, ruleID, msg string) {
	label := t.label()
	if t.Unknown {
		return false, "", "Tool '" + label + "' denied: its definition could not be verified"
	}
	var args *toolArgs
	if t.IsCall && tp.hasParams() {
		args = parseToolArgs(t.Args)
	}
	var first, granted *toolOutcome
	names := make([]string, 0, 1+len(t.Alt))
	if t.Name != "" {
		names = append(names, t.Name)
	}
	for _, a := range t.Alt {
		if a != "" && a != t.Name {
			names = append(names, a)
		}
	}
	if len(names) == 0 {
		names = append(names, "")
	}
	for _, n := range names {
		o := tp.decide(n, t.Type, args)
		if !o.allowed && o.byRule { // an explicit deny on any of the tool's names wins
			return false, o.ruleID, tp.message(label, o.ruleID, denyText(label, &o))
		}
		if first == nil {
			first = &o
		}
		if o.allowed && granted == nil {
			granted = &o
		}
	}
	for _, n := range t.DenyAlt {
		if n == "" {
			continue
		}
		if o := tp.decide(n, t.Type, args); !o.allowed && o.byRule {
			return false, o.ruleID, tp.message(label, o.ruleID, denyText(label, &o))
		}
	}
	if granted != nil {
		return true, granted.ruleID, ""
	}
	return false, first.ruleID, tp.message(label, first.ruleID, denyText(label, first))
}

func denyText(label string, o *toolOutcome) string {
	switch {
	case o.msg != "" && o.byRule:
		return "Tool '" + label + "' " + o.msg
	case o.msg != "":
		return o.msg + " (tool '" + label + "')"
	case o.byRule:
		return "Tool '" + label + "' denied by rule '" + o.ruleID + "'"
	}
	return "Tool '" + label + "' denied by default action"
}

func (tp *toolPerm) hasParams() bool {
	for i := range tp.rules {
		if len(tp.rules[i].params) > 0 {
			return true
		}
	}
	return false
}

func (tp *toolPerm) message(tool, ruleID, def string) string {
	if tp.tmpl == "" {
		return def
	}
	// The tool name is always present in the verdict, whatever the template says: a caller must be able to
	// tell which tool to remove.
	out := strings.NewReplacer("{tool_name}", tool, "{rule_id}", ruleID, "{default_message}", def).Replace(tp.tmpl)
	if !strings.Contains(out, tool) {
		out += " (tool '" + tool + "')"
	}
	return out
}

// toolArgs is a parsed arguments object: every leaf value by path ("a.b", "items[]"), rendered as text
// (strings as they are, numbers as written, true / false / null).
type toolArgs struct {
	leaves map[string][]string
	err    string // non-empty: the arguments cannot be judged
}

func parseToolArgs(raw string) *toolArgs {
	a := &toolArgs{}
	raw = strings.TrimSpace(raw)
	switch {
	case raw == "":
		a.err = "is missing arguments"
		return a
	case len(raw) > maxToolArgsBytes:
		a.err = "arguments are too large to verify"
		return a
	case !utf8.ValidString(raw):
		a.err = "arguments could not be parsed"
		return a
	}
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.UseNumber()
	a.leaves = map[string][]string{}
	n := 0
	tok, err := dec.Token()
	if err != nil {
		a.err = "arguments could not be parsed"
		return a
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		// Some providers deliver arguments as a JSON string holding the object.
		if s, isStr := tok.(string); isStr {
			if _, rerr := dec.Token(); rerr == io.EOF {
				if inner := strings.TrimSpace(s); strings.HasPrefix(inner, "{") {
					return parseToolArgs(inner)
				}
			}
		}
		a.err = "arguments must be a JSON object"
		return a
	}
	if err := walkArgsObject(dec, "", 1, a.leaves, &n); err != nil {
		a.err, a.leaves = "arguments could not be parsed", nil
		return a
	}
	if _, err := dec.Token(); err != io.EOF { // trailing data after the object
		a.err, a.leaves = "arguments could not be parsed", nil
		return a
	}
	if len(a.leaves) == 0 && n == 0 {
		a.err, a.leaves = "is missing arguments", nil
	}
	return a
}

var errArgsShape = errors.New("arguments too deep or too large")

// walkArgsObject reads the members of an object whose '{' was already consumed. Duplicate keys are all
// collected, so a pattern sees every value a lenient parser on the client might pick.
func walkArgsObject(dec *json.Decoder, path string, depth int, out map[string][]string, n *int) error {
	if depth > maxToolArgsDepth {
		return errArgsShape
	}
	for dec.More() {
		kt, err := dec.Token()
		if err != nil {
			return err
		}
		key, ok := kt.(string)
		if !ok {
			return errArgsShape
		}
		p := key
		if path != "" {
			p = path + "." + key
		}
		if err := walkArgsValue(dec, p, depth, out, n); err != nil {
			return err
		}
	}
	_, err := dec.Token() // '}'
	return err
}

func walkArgsValue(dec *json.Decoder, path string, depth int, out map[string][]string, n *int) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			return walkArgsObject(dec, path, depth+1, out, n)
		case '[':
			if depth+1 > maxToolArgsDepth {
				return errArgsShape
			}
			lp := "[]"
			if path != "" {
				lp = path + "[]"
			}
			for dec.More() {
				if err := walkArgsValue(dec, lp, depth+1, out, n); err != nil {
					return err
				}
			}
			_, err := dec.Token() // ']'
			return err
		}
		return errArgsShape
	case string:
		return addLeaf(out, n, path, t)
	case json.Number:
		return addLeaf(out, n, path, t.String())
	case bool:
		if t {
			return addLeaf(out, n, path, "true")
		}
		return addLeaf(out, n, path, "false")
	case nil:
		return addLeaf(out, n, path, "null")
	}
	return errArgsShape
}

func addLeaf(out map[string][]string, n *int, path, v string) error {
	if *n++; *n > maxToolArgsLeaves {
		return errArgsShape
	}
	if path != "" {
		out[path] = append(out[path], v)
	}
	return nil
}

// ---- Set API ----

// HasToolInput reports whether a tool_permission guardrail applies to the tools a request declares.
func (s *Set) HasToolInput() bool { return s != nil && len(s.toolIn) > 0 }

// HasToolOutput reports whether a tool_permission guardrail applies to the tool calls a model returns.
func (s *Set) HasToolOutput() bool { return s != nil && len(s.toolOut) > 0 }

// HasToolAny reports whether any tool_permission guardrail is active (either stage).
func (s *Set) HasToolAny() bool { return s.HasToolInput() || s.HasToolOutput() }

// CheckDeclaredTools evaluates the tools a request declares against the input-stage tool_permission
// guardrails.
func (s *Set) CheckDeclaredTools(refs []ToolRef) ToolVerdict {
	if s == nil {
		return ToolVerdict{}
	}
	return checkTools(s.toolIn, refs)
}

// CheckToolCalls evaluates the tool calls a model returned against the output-stage tool_permission
// guardrails.
func (s *Set) CheckToolCalls(refs []ToolRef) ToolVerdict {
	if s == nil {
		return ToolVerdict{}
	}
	return checkTools(s.toolOut, refs)
}

// CheckToolsAnyStage evaluates refs against every tool_permission guardrail of the set, whatever its
// stage. It serves the places where a tool is declared and executed in one step (an MCP tools/call) or
// where the model's output cannot be inspected (vendor pass-through): there a guardrail configured for
// either stage must hold.
func (s *Set) CheckToolsAnyStage(refs []ToolRef) ToolVerdict {
	if s == nil {
		return ToolVerdict{}
	}
	if len(s.toolOut) == 0 {
		return checkTools(s.toolIn, refs)
	}
	all := make([]*guard, 0, len(s.toolIn)+len(s.toolOut))
	all = append(all, s.toolIn...)
next:
	for _, g := range s.toolOut {
		for _, h := range s.toolIn {
			if h == g {
				continue next
			}
		}
		all = append(all, g)
	}
	return checkTools(all, refs)
}

// ToolArgRulesUnverifiable reports whether an output-stage tool_permission guardrail of the set decides on
// call arguments (allowed_param_patterns): where the model's calls cannot be inspected, such a guardrail
// cannot be honoured.
func (s *Set) ToolArgRulesUnverifiable() (guardrailName string, yes bool) {
	if s == nil {
		return "", false
	}
	for _, g := range s.toolOut {
		if g.tp.hasParams() {
			return g.name, true
		}
	}
	return "", false
}

func checkTools(guards []*guard, refs []ToolRef) ToolVerdict {
	var v ToolVerdict
	if len(guards) == 0 || len(refs) == 0 {
		return v
	}
	for _, g := range guards {
		v.Applied = append(v.Applied, g.name)
		for i := range refs {
			if _, done := v.DeniedIndex(i); done && (v.Block || g.tp.rewrite) {
				continue // already refused, and this guardrail cannot change how
			}
			allowed, ruleID, msg := g.tp.check(&refs[i])
			if allowed {
				continue
			}
			if !g.tp.rewrite {
				v.Block = true
			}
			if _, done := v.DeniedIndex(i); !done {
				v.Denied = append(v.Denied, ToolDenial{Index: i, Guardrail: g.name, RuleID: ruleID, Tool: refs[i].label(), Message: msg})
			}
		}
	}
	return v
}

// compactJSON renders raw JSON on one line; raw itself when it is not valid JSON.
func compactJSON(raw []byte) string {
	var b bytes.Buffer
	if json.Compact(&b, raw) != nil {
		return string(raw)
	}
	return b.String()
}
