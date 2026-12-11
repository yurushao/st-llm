// Package guardrail implements content safety and data-loss prevention (内容安全 / 敏感信息脱敏) for
// prompts and model output: PII detection with checksum validation, keyword block lists
// (Aho-Corasick over normalised text), RE2 patterns and external moderation webhooks.
//
// An Engine is compiled once from configuration and is immutable; Select picks the guardrails that
// apply to a request; the resulting Set checks texts (CheckInput / CheckOutput) or streams
// (NewStreamChecker). Guardrails run in configuration order; a mask guardrail hands its masked text to
// the guardrails after it; the first blocking guardrail ends the check.
package guardrail

import (
	"context"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"stllm/internal/config"
)

// maxHits caps Verdict.Hits.
const maxHits = 32

// Hit is one detection. Match is truncated/masked so logs don't re-leak the secret: pii hits carry the
// masked rendering (e.g. 138****5678), keyword hits the normalised block-list entry (at most 32 runes),
// regex hits at most the first and last two characters, webhook hits nothing.
type Hit struct{ Guardrail, Category, Match string }

// Verdict is the outcome of checking one text.
type Verdict struct {
	Blocked   bool
	Guardrail string // name of the guardrail that blocked (first one)
	Category  string
	Message   string // Chinese, client-safe (does not echo the matched text)
	Masked    int    // number of replacements made by mask-action guardrails
	Hits      []Hit  // everything detected (block, mask and log actions), capped at 32
	// Reply: the block is to be answered as a normal completion whose text is Message, with the model
	// never called (block_code_execution on a request), instead of an error.
	Reply bool
}

func (v *Verdict) addHit(h Hit) {
	if len(v.Hits) < maxHits {
		v.Hits = append(v.Hits, h)
	}
}

// MergeVerdicts combines verdicts from several texts of one request: blocked if any is blocked (the
// first blocked verdict supplies Guardrail/Category/Message), Masked summed, Hits concatenated (cap 32).
func MergeVerdicts(vs ...Verdict) Verdict {
	var out Verdict
	for i := range vs {
		v := &vs[i]
		if v.Blocked && !out.Blocked {
			out.Blocked, out.Guardrail, out.Category, out.Message = true, v.Guardrail, v.Category, v.Message
			out.Reply = v.Reply
		}
		out.Masked += v.Masked
		for _, h := range v.Hits {
			out.addHit(h)
		}
	}
	return out
}

type action uint8

const (
	actBlock action = iota
	actMask
	actLog
)

const (
	typPII = iota
	typKeyword
	typRegex
	typWebhook
	typRemote     // third-party provider (provider_*.go)
	typToolPerm   // tool_permission (toolperm.go): judges tools, never text
	typCodeExec   // block_code_execution (codeexec.go)
	typInjection  // prompt_injection (injection.go)
	typCustomCode // custom_code (customcode.go)
)

var typeNames = [...]string{typPII: "pii", typKeyword: "keyword", typRegex: "regex", typWebhook: "webhook",
	typRemote: "remote", typToolPerm: "tool_permission", typCodeExec: "block_code_execution", typInjection: "prompt_injection",
	typCustomCode: "custom_code"}

const (
	stageInput  = "input"
	stageOutput = "output"

	catKeyword      = "keyword"
	catRegex        = "regex"
	catWebhook      = "webhook"
	catWebhookError = "webhook_error"
)

// guard is one compiled guardrail.
type guard struct {
	name          string
	typ           int
	action        action
	input, output bool
	defaultOn     bool

	ents    uint16           // pii
	kw      *automaton       // keyword
	res     []*regexp.Regexp // regex
	resName []string
	hook    *webhook      // webhook
	remote  remoteChecker // third-party provider
	tp      *toolPerm     // tool_permission
	ce      *codeExec     // block_code_execution
	kind    string        // the configured type, for reports
	inj     *injector     // prompt_injection
	cc      *customCode   // custom_code
	decode  decodeSet     // pii / keyword / regex: encodings whose decoded form is inspected too
}

// Engine holds the compiled guardrails; it is immutable and safe for concurrent use.
type Engine struct {
	guards []*guard
	byName map[string]int
	names  []string
	def    *Set // every default_on guardrail
}

// New compiles all configured guardrails (loads keyword files, compiles regexes, builds automata).
// httpClient is used by webhook guardrails (nil → default client with a 10s overall timeout; the
// per-guardrail webhook timeout applies on top of either).
func New(cfgs []config.Guardrail, httpClient *http.Client) (*Engine, error) {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 10 * time.Second}
	}
	e := &Engine{byName: make(map[string]int, len(cfgs))}
	for i := range cfgs {
		c := &cfgs[i]
		name := c.Name
		if name == "" {
			name = fmt.Sprintf("%s-%d", c.Type, i)
		}
		if _, dup := e.byName[name]; dup {
			return nil, fmt.Errorf("guardrail %s: 名称重复", name)
		}
		g := &guard{name: name, defaultOn: c.DefaultOn == nil || *c.DefaultOn, kind: c.Type}
		switch c.Stage {
		case "", stageInput:
			g.input = true
		case stageOutput:
			g.output = true
		case "both":
			g.input, g.output = true, true
		default:
			return nil, fmt.Errorf("guardrail %s: 不支持的 stage %q（可选 input、output、both）", name, c.Stage)
		}
		switch c.Action {
		case "block":
			g.action = actBlock
		case "mask":
			g.action = actMask
		case "log":
			g.action = actLog
		case "":
			if c.Type == "pii" {
				g.action = actMask
			}
		default:
			return nil, fmt.Errorf("guardrail %s: 不支持的 action %q（可选 block、mask、log）", name, c.Action)
		}
		var err error
		switch c.Type {
		case "pii":
			g.typ = typPII
			g.ents, err = parseEntities(c.Entities)
		case "keyword":
			g.typ = typKeyword
			words := slices.Clone(c.Keywords)
			for _, path := range c.KeywordFiles {
				if words, err = loadKeywordFile(path, words); err != nil {
					return nil, fmt.Errorf("guardrail %s: 无法读取关键词文件 %q: %w", name, path, err)
				}
			}
			g.kw, err = buildAutomaton(words)
		case "regex":
			g.typ = typRegex
			for _, p := range c.Patterns {
				re, cerr := regexp.Compile(p.Regex)
				if cerr != nil {
					return nil, fmt.Errorf("guardrail %s: 正则 %q 无效: %w", name, p.Name, cerr)
				}
				pn := p.Name
				if pn == "" {
					pn = catRegex
				}
				g.res, g.resName = append(g.res, re), append(g.resName, pn)
			}
		case "prompt_injection":
			g.typ = typInjection
			g.inj, err = newInjector(c, g.action)
		case "webhook":
			g.typ = typWebhook
			g.hook, err = newWebhook(&c.Webhook, httpClient)
		case "tool_permission":
			g.typ = typToolPerm
			g.tp, err = newToolPerm(&c.GuardrailToolPermission)
		case "block_code_execution":
			g.typ = typCodeExec
			g.ce, err = newCodeExec(&c.GuardrailCodeExecution)
		case "custom_code":
			g.typ = typCustomCode
			g.cc, err = newCustomCode(&c.GuardrailCustomCode, g.action)
		default:
			if g.remote, err = newRemoteChecker(c, g.action, httpClient); g.remote == nil && err == nil {
				return nil, fmt.Errorf("guardrail %s: 不支持的 type %q", name, c.Type)
			}
			g.typ = typRemote
		}
		if err == nil && g.typ != typInjection && len(c.Decode) > 0 {
			if g.typ != typPII && g.typ != typKeyword && g.typ != typRegex {
				err = fmt.Errorf("decode 仅适用于 pii、keyword、regex、prompt_injection 类型")
			} else {
				g.decode, err = parseDecode(c.Decode)
			}
		}
		if err != nil {
			return nil, fmt.Errorf("guardrail %s: %w", name, err)
		}
		e.byName[name] = len(e.guards)
		e.guards = append(e.guards, g)
		e.names = append(e.names, name)
	}
	var def []*guard
	for _, g := range e.guards {
		if g.defaultOn {
			def = append(def, g)
		}
	}
	e.def = newSet(def)
	return e, nil
}

func parseEntities(names []string) (uint16, error) {
	if len(names) == 0 {
		return defaultEntities, nil
	}
	var mask uint16
next:
	for _, n := range names {
		n = strings.ToLower(strings.TrimSpace(n))
		for i, en := range entityNames {
			if n == en {
				mask |= 1 << i
				continue next
			}
		}
		return 0, fmt.Errorf("不支持的 PII 实体 %q（可选 %s）", n, strings.Join(entityNames[:], "、"))
	}
	return mask, nil
}

// Names lists the configured guardrails in configuration order.
func (e *Engine) Names() []string {
	if e == nil {
		return nil
	}
	return slices.Clone(e.names)
}

// Select returns the active set for a request: every guardrail with default_on plus those named in
// extra (per-key opt-in), in configuration order. Unknown names are ignored. The result may be nil
// (nil Engine); a nil *Set is valid and is a no-op.
func (e *Engine) Select(extra []string) *Set {
	return e.SelectWith(Selection{Extra: extra})
}

// Selection says which guardrails apply to one request besides the default_on ones, and which of the
// default_on ones an administrator exempted the caller from.
type Selection struct {
	// Extra names guardrails to add (attached to the key or team, or asked for by the request).
	Extra []string
	// DisableDefault drops every default_on guardrail that Extra does not name.
	DisableDefault bool
	// OptOut drops the named default_on guardrails that Extra does not name.
	OptOut []string
}

// SelectWith is Select with opt-outs. A guardrail named in Extra always applies: an exemption from the
// defaults never removes a guardrail somebody attached on purpose.
func (e *Engine) SelectWith(sel Selection) *Set {
	if e == nil {
		return nil
	}
	optIn := false
	for _, n := range sel.Extra {
		if i, ok := e.byName[n]; ok && (!e.guards[i].defaultOn || sel.DisableDefault || len(sel.OptOut) > 0) {
			optIn = true
			break
		}
	}
	if !optIn && !sel.DisableDefault && len(sel.OptOut) == 0 {
		return e.def // shared, immutable: the common path allocates nothing
	}
	on := make([]bool, len(e.guards))
	for i, g := range e.guards {
		on[i] = g.defaultOn && !sel.DisableDefault
	}
	for _, n := range sel.OptOut {
		if i, ok := e.byName[n]; ok && e.guards[i].defaultOn {
			on[i] = false
		}
	}
	for _, n := range sel.Extra {
		if i, ok := e.byName[n]; ok {
			on[i] = true
		}
	}
	var gs []*guard
	for i, g := range e.guards {
		if on[i] {
			gs = append(gs, g)
		}
	}
	return newSet(gs)
}

// Set is the immutable list of guardrails active for one request.
type Set struct {
	in, out []*guard
	outMask bool
	outHold bool // an output guardrail judges complete texts only; see HoldsOutput
	// tool_permission guardrails: they judge tools (toolperm.go), not text.
	toolIn, toolOut []*guard
	names           []string
	inj             []*guard // prompt_injection guardrails, whatever their stage (see CheckToolResult)
}

func newSet(gs []*guard) *Set {
	s := &Set{}
	for _, g := range gs {
		s.names = append(s.names, g.name)
		if g.typ == typToolPerm {
			if g.input {
				s.toolIn = append(s.toolIn, g)
			}
			if g.output {
				s.toolOut = append(s.toolOut, g)
			}
			continue
		}
		if g.typ == typInjection {
			s.inj = append(s.inj, g)
		}
		if g.input {
			s.in = append(s.in, g)
		}
		if g.output {
			s.out = append(s.out, g)
			if g.action == actMask {
				s.outMask = true
			}
			if g.holdsOutput() {
				s.outHold = true
			}
		}
	}
	return s
}

// holdsOutput: the guardrail needs the complete model output before it can judge it.
func (g *guard) holdsOutput() bool {
	if h, ok := g.remote.(remoteHolder); ok && h.holdOutput() {
		return true
	}
	return g.typ == typCustomCode
}

// HoldsOutput reports whether a streamed response must be held back in full and checked with CheckOutput
// before anything is delivered: an output guardrail of the set judges complete texts only (bedrock,
// custom_code), so a verdict on a prefix would be wrong and a verdict after delivery useless.
func (s *Set) HoldsOutput() bool { return s != nil && s.outHold }

// HasInput reports whether any guardrail applies to request content.
func (s *Set) HasInput() bool { return s != nil && len(s.in) > 0 }

// HasOutput reports whether any guardrail applies to model output.
func (s *Set) HasOutput() bool { return s != nil && len(s.out) > 0 }

// NeedsOutputBuffering is true when an output guardrail has action mask: a streamed response must
// then be buffered and passed through CheckOutput, or masking is skipped (StreamChecker only detects).
func (s *Set) NeedsOutputBuffering() bool { return s != nil && s.outMask }

// CheckInput runs the input-stage guardrails over one text, in config order, and returns the
// (possibly masked) text. When the verdict is Blocked the returned text must not be used.
func (s *Set) CheckInput(ctx context.Context, text string) (string, Verdict) {
	return s.CheckInputRec(ctx, text, nil)
}

// CheckInputRec is CheckInput that also reports what each guardrail did to rec (nil = no report).
func (s *Set) CheckInputRec(ctx context.Context, text string, rec *Recorder) (string, Verdict) {
	if s == nil || len(s.in) == 0 || text == "" {
		return text, Verdict{}
	}
	return check(ctx, stageInput, s.in, text, rec)
}

// CheckOutputRec is CheckOutput that also reports what each guardrail did to rec (nil = no report).
func (s *Set) CheckOutputRec(ctx context.Context, text string, rec *Recorder) (string, Verdict) {
	if s == nil || len(s.out) == 0 || text == "" {
		return text, Verdict{}
	}
	return check(ctx, stageOutput, s.out, text, rec)
}

// Names lists the guardrails of the set in evaluation order.
func (s *Set) Names() []string {
	if s == nil {
		return nil
	}
	return s.names
}

// Empty reports whether the set holds no guardrail at all.
func (s *Set) Empty() bool { return s == nil || len(s.names) == 0 }

// CheckOutput is CheckInput for the output stage.
func (s *Set) CheckOutput(ctx context.Context, text string) (string, Verdict) {
	if s == nil || len(s.out) == 0 || text == "" {
		return text, Verdict{}
	}
	return check(ctx, stageOutput, s.out, text, nil)
}

func check(ctx context.Context, stage string, guards []*guard, text string, rec *Recorder) (string, Verdict) {
	var v Verdict
	var scratch [24]span
	for _, g := range guards {
		var t0 time.Time
		if rec != nil {
			t0 = time.Now()
		}
		if g.typ == typInjection {
			hits := len(v.Hits)
			blocked := g.runInjection(ctx, stage, text, &v)
			if rec != nil {
				rec.external(g, stage, t0, blocked, v.Hits[min(hits, len(v.Hits)):], 0)
			}
			if blocked {
				return text, v
			}
			continue
		}
		if g.typ == typWebhook || g.typ == typRemote || g.typ == typCodeExec || g.typ == typCustomCode {
			var blocked bool
			hits, masked := len(v.Hits), v.Masked
			if g.typ == typCodeExec {
				text, blocked = g.runCodeExec(stage, text, &v)
			} else if g.typ == typCustomCode {
				text, blocked = g.runCustomCode(ctx, stage, text, &v, true)
			} else {
				text, blocked = g.runExternal(ctx, stage, text, &v, true)
			}
			if rec != nil {
				rec.external(g, stage, t0, blocked, v.Hits[min(hits, len(v.Hits)):], v.Masked-masked)
			}
			if blocked {
				return text, v
			}
			continue
		}
		if g.decode != 0 {
			var blocked bool
			if text, blocked = g.checkDecoded(stage, text, &v); blocked {
				return text, v
			}
		}
		limit := math.MaxInt
		switch g.action {
		case actBlock:
			limit = 1
		case actLog:
			limit = maxHits
		}
		sp := g.detect(text, scratch[:0], limit)
		if rec != nil {
			rec.local(g, stage, t0, sp)
		}
		if len(sp) == 0 {
			continue
		}
		if g.action == actMask && g.typ == typKeyword {
			sp = mergeSpans(sp)
		}
		for i := 0; i < len(sp) && len(v.Hits) < maxHits; i++ {
			v.Hits = append(v.Hits, g.hit(text, sp[i]))
		}
		switch g.action {
		case actBlock:
			v.block(g, stage, g.category(sp[0]), "")
			return text, v
		case actMask:
			text = g.mask(text, sp)
			v.Masked += len(sp)
		}
	}
	return text, v
}

// detect returns the matches of a pii / keyword / regex guardrail in text: disjoint and ordered by
// position for pii and regex; ordered by end offset (possibly overlapping) for keyword. At most about
// limit matches are collected for keyword and regex guardrails.
func (g *guard) detect(text string, sp []span, limit int) []span {
	switch g.typ {
	case typPII:
		return resolveOverlaps(scanPII(text, g.ents, sp), piiRank)
	case typKeyword:
		var m kwMatcher
		m.a = g.kw
		return m.feed(text, 0, sp, limit)
	case typRegex:
		for id, re := range g.res {
			if limit == 1 {
				if loc := re.FindStringIndex(text); loc != nil && loc[1] > loc[0] {
					return append(sp, span{loc[0], loc[1], id})
				} else if loc == nil {
					continue
				}
			}
			for _, loc := range re.FindAllStringIndex(text, -1) {
				if loc[1] > loc[0] { // empty matches carry no content
					sp = append(sp, span{loc[0], loc[1], id})
				}
			}
			if limit == 1 && len(sp) > 0 {
				return sp[:1]
			}
		}
		// Overlaps between patterns: longest wins, then the pattern configured first.
		return resolveOverlaps(sp, func(id int) int { return -id })
	}
	return sp
}

func (g *guard) category(m span) string {
	switch g.typ {
	case typPII:
		return entityNames[m.id]
	case typRegex:
		return g.resName[m.id]
	}
	return catKeyword
}

func (g *guard) hit(text string, m span) Hit {
	h := Hit{Guardrail: g.name, Category: g.category(m)}
	switch g.typ {
	case typPII:
		h.Match = string(appendPIIMask(nil, m.id, text[m.start:m.end]))
	case typKeyword:
		h.Match = truncateRunes(g.kw.words[m.id], 32)
	case typRegex:
		h.Match = obscure(text[m.start:m.end])
	}
	return h
}

// mask rewrites text with every span replaced by its masked form. sp must be disjoint and sorted.
func (g *guard) mask(text string, sp []span) string {
	b := make([]byte, 0, len(text)+16)
	last := 0
	for _, m := range sp {
		b = append(b, text[last:m.start]...)
		switch g.typ {
		case typPII:
			b = appendPIIMask(b, m.id, text[m.start:m.end])
		case typKeyword:
			b = append(b, kwMask...)
		case typRegex:
			b = append(b, "[已脱敏:"...)
			b = append(b, g.resName[m.id]...)
			b = append(b, ']')
		}
		last = m.end
	}
	b = append(b, text[last:]...)
	return string(b)
}

func (g *guard) label(category string) string {
	switch g.typ {
	case typPII:
		for i, n := range entityNames {
			if n == category {
				return entityLabels[i]
			}
		}
	case typKeyword:
		return "敏感词"
	case typRegex:
		return "自定义规则"
	}
	return "外部内容审核"
}

// block marks the verdict as blocked by g. msg overrides the default client message when non-empty.
func (v *Verdict) block(g *guard, stage, category, msg string) {
	if msg == "" {
		subject := "请求内容"
		if stage == stageOutput {
			subject = "模型输出"
		}
		msg = subject + "触发内容安全策略（" + g.label(category) + "），已被拦截"
	}
	v.Blocked, v.Guardrail, v.Category, v.Message = true, g.name, category, msg
}

func sortSpans(sp []span) {
	slices.SortFunc(sp, func(a, b span) int {
		if a.start != b.start {
			return a.start - b.start
		}
		return b.end - a.end
	})
}

func truncateRunes(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	i := 0
	for k := 0; k < n; k++ {
		_, w := utf8.DecodeRuneInString(s[i:])
		i += w
	}
	return s[:i] + "…"
}

// obscure renders a regex match for logs: first and last two characters around "***" when it is at
// least 8 characters long, otherwise just "***".
func obscure(s string) string {
	s = strings.ToValidUTF8(s, "?")
	rs := utf8.RuneCountInString(s)
	if rs < 8 {
		return "***"
	}
	head := 0
	for k := 0; k < 2; k++ {
		_, w := utf8.DecodeRuneInString(s[head:])
		head += w
	}
	tail := len(s)
	for k := 0; k < 2; k++ {
		_, w := utf8.DecodeLastRuneInString(s[:tail])
		tail -= w
	}
	return s[:head] + "***" + s[tail:]
}

func validHTTPURL(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != ""
}
