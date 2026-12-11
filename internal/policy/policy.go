// Package policy resolves guardrail policies (LiteLLM's "policy engine"): named policies that add and remove
// guardrails, inherit from one another and may be limited to some models, bound to requests by attachments
// (global, teams, keys, models, tags).
//
// An Engine is built once from the policies and attachments in force and is immutable; Resolve computes the
// guardrails that the policies contribute to one request and explains where each came from.
//
// Semantics (LiteLLM's, unless marked "stllm"):
//
//   - An attachment is in scope when every dimension it names matches the request: teams (team alias; stllm:
//     or team id), keys (key alias), models (the requested model; stllm: or the model group it resolved to),
//     tags (any request tag matches any pattern). A dimension that is not named matches everything; tags that
//     are not named are not looked at. scope "*" matches every request. A request without a value for a named
//     dimension (no team, a key without alias) only matches the pattern "*".
//   - Patterns are literal names with "*" as a wildcard (LiteLLM: only a trailing "*"; stllm: anywhere).
//   - A policy applies when it exists and at least one policy of its inheritance chain has no condition or a
//     condition that holds. Attachments whose policy does not apply are ignored.
//   - Attachments marked default only count when no other attachment is in scope.
//   - The guardrails of a policy are computed along its chain from the root ancestor to the policy itself:
//     a chain member whose condition fails is skipped (its add AND its remove), otherwise its add list is
//     added and then its remove list removed. A child therefore keeps the guardrails of an unconditional
//     parent when only its own condition fails.
//   - The request gets the union over all applying policies. `remove` only ever takes away what an ancestor of
//     the same policy added: it cannot remove a guardrail contributed by another policy, a default_on
//     guardrail, or one attached to the key or team.
//   - condition.model: one pattern or a list; a pattern holds when it equals the model or, read as a regular
//     expression (stllm: RE2), matches the whole model name.
//
// Inheritance is cycle-safe: a chain stops at the first policy seen twice (and at a parent that does not
// exist); both are reported as warnings by Build and as chain steps by Resolve.
//
// Resolve is deterministic: guardrails are returned sorted, policies in attachment order (explicit priority
// ascending, then attachments without priority; ties by breadth — global first — and then by id).
package policy

import (
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// Policy is one policy version.
type Policy struct {
	ID          string
	Name        string
	Inherit     string
	Description string
	Add, Remove []string
	// Models is condition.model (empty = no condition).
	Models []string
	Source string // "db" | "config"
}

// Attachment binds a policy to a scope.
type Attachment struct {
	ID       string
	Policy   string
	Scope    string // "*" = every request
	Teams    []string
	Keys     []string
	Models   []string
	Tags     []string
	Priority *int
	Default  bool
	Source   string // "db" | "config"
}

// Global reports scope "*".
func (a *Attachment) Global() bool { return a.Scope == "*" }

// Context is what a request is matched on.
type Context struct {
	TeamAlias, TeamID string
	KeyAlias          string
	Model, Group      string
	Tags              []string
}

// Named is a policy applied by name rather than through an attachment (request body, key or team metadata).
type Named struct {
	Name string // policy name, or a policy version id when ByID
	ByID bool
	Via  string // "request" | "key" | "team"
}

// ChainStep is one policy of an inheritance chain, root first.
type ChainStep struct {
	Policy  string   `json:"policy_name"`
	Applied bool     `json:"applied"`
	Reason  string   `json:"reason,omitempty"` // why it was skipped: "condition"
	Added   []string `json:"guardrails_added,omitempty"`
	Removed []string `json:"guardrails_removed,omitempty"`
}

// Applied is one policy that contributed to a request.
type Applied struct {
	Policy       string      `json:"policy_name"`
	PolicyID     string      `json:"policy_id,omitempty"`
	Via          string      `json:"matched_via"`
	AttachmentID string      `json:"attachment_id,omitempty"`
	Guardrails   []string    `json:"guardrails_added"`
	Chain        []ChainStep `json:"inheritance_chain"`
	Truncated    string      `json:"chain_truncated,omitempty"` // "cycle" | "missing_parent"
}

// Resolution is the outcome for one request. It is shared between requests and must not be modified.
type Resolution struct {
	Guardrails []string  // union, sorted
	Policies   []Applied // in attachment order, then the named ones
	Unknown    []Named   // named policies that do not exist
}

// Names lists the applied policies.
func (r *Resolution) Names() []string {
	if r == nil {
		return nil
	}
	out := make([]string, len(r.Policies))
	for i := range r.Policies {
		out[i] = r.Policies[i].Policy
	}
	return out
}

// Sources lists "policy=matched_via" for every applied policy.
func (r *Resolution) Sources() []string {
	if r == nil {
		return nil
	}
	out := make([]string, len(r.Policies))
	for i := range r.Policies {
		out[i] = r.Policies[i].Policy + "=" + r.Policies[i].Via
	}
	return out
}

type matcher struct {
	lit string
	re  *regexp.Regexp // nil: literal only
}

type compiled struct {
	Policy
	cond []matcher
}

func (c *compiled) holds(ctx *Context) bool {
	if len(c.cond) == 0 {
		return true
	}
	for _, v := range [...]string{ctx.Model, ctx.Group} {
		if v == "" {
			continue
		}
		for i := range c.cond {
			if c.cond[i].lit == v || c.cond[i].re != nil && c.cond[i].re.MatchString(v) {
				return true
			}
		}
	}
	return false
}

// CompileModelPattern compiles one condition.model pattern the way the engine reads it: the whole model name
// must match. An error means the pattern is not a valid RE2 expression (it then only matches literally).
func CompileModelPattern(p string) (*regexp.Regexp, error) {
	return regexp.Compile(`^(?:` + p + `)$`)
}

// Engine is an immutable snapshot of policies and attachments.
type Engine struct {
	byName   map[string]*compiled // the version in force (production) of each policy
	byID     map[string]*compiled // every version that may be named by id
	atts     []*Attachment        // sorted
	warnings []string

	mu    sync.RWMutex
	cache map[string]*Resolution
}

const (
	maxCache    = 4096
	maxCacheKey = 512
	maxChain    = 64
)

// Build compiles a snapshot. production holds the version in force of each policy (unique names; a duplicate
// name is ignored with a warning), others the remaining versions (reachable by id only). It never fails:
// what cannot be honoured is reported in Warnings.
func Build(production, others []Policy, attachments []Attachment) *Engine {
	e := &Engine{byName: make(map[string]*compiled, len(production)), byID: make(map[string]*compiled, len(production)+len(others))}
	comp := func(p Policy) *compiled {
		c := &compiled{Policy: p}
		for _, pat := range p.Models {
			m := matcher{lit: pat}
			if re, err := CompileModelPattern(pat); err == nil {
				m.re = re
			} else {
				e.warnings = append(e.warnings, "policy "+p.Name+": condition.model pattern is not a valid RE2 expression and only matches literally: "+pat)
			}
			c.cond = append(c.cond, m)
		}
		return c
	}
	for _, p := range production {
		if _, dup := e.byName[p.Name]; dup {
			e.warnings = append(e.warnings, "policy "+p.Name+": more than one version in force; the first is used")
			continue
		}
		c := comp(p)
		e.byName[p.Name] = c
		if p.ID != "" {
			e.byID[p.ID] = c
		}
	}
	for _, p := range others {
		if p.ID != "" {
			if _, dup := e.byID[p.ID]; !dup {
				e.byID[p.ID] = comp(p)
			}
		}
	}
	names := make([]string, 0, len(e.byName))
	for n := range e.byName {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if _, trunc := e.chain(e.byName[n]); trunc != "" {
			e.warnings = append(e.warnings, "policy "+n+": inheritance chain is incomplete ("+trunc+")")
		}
	}
	e.atts = make([]*Attachment, 0, len(attachments))
	for i := range attachments {
		a := attachments[i]
		if _, ok := e.byName[a.Policy]; !ok {
			e.warnings = append(e.warnings, "attachment "+a.ID+": policy "+a.Policy+" does not exist (or has no version in force); the attachment is ignored")
		}
		e.atts = append(e.atts, &a)
	}
	sort.SliceStable(e.atts, func(i, j int) bool { return attLess(e.atts[i], e.atts[j]) })
	return e
}

func specificity(a *Attachment) (int, int) {
	if a.Global() {
		return 0, 0
	}
	n, sum := 0, 0
	for i, vals := range [...][]string{a.Teams, a.Keys, a.Tags, a.Models} {
		if len(vals) > 0 {
			n++
			sum += i + 1
		}
	}
	return n, sum
}

func attLess(a, b *Attachment) bool {
	ap, bp := a.Priority != nil, b.Priority != nil
	if ap != bp {
		return ap
	}
	if ap && *a.Priority != *b.Priority {
		return *a.Priority < *b.Priority
	}
	an, as := specificity(a)
	bn, bs := specificity(b)
	if an != bn {
		return an < bn
	}
	if as != bs {
		return as < bs
	}
	return a.ID < b.ID
}

// Empty reports whether the engine can never contribute anything: no attachment and no policy.
func (e *Engine) Empty() bool { return e == nil || len(e.atts) == 0 && len(e.byName) == 0 }

// HasAttachments reports whether any attachment exists (a request without named policies needs no
// resolution otherwise).
func (e *Engine) HasAttachments() bool { return e != nil && len(e.atts) > 0 }

// Warnings lists what Build could not honour.
func (e *Engine) Warnings() []string {
	if e == nil {
		return nil
	}
	return e.warnings
}

// Has reports whether a policy of this name is in force.
func (e *Engine) Has(name string) bool {
	if e == nil {
		return false
	}
	_, ok := e.byName[name]
	return ok
}

// HasID reports whether a policy version with this id is loaded.
func (e *Engine) HasID(id string) bool {
	if e == nil {
		return false
	}
	_, ok := e.byID[id]
	return ok
}

// Match reports whether value matches a pattern: literal, with "*" matching any run of characters.
func Match(pattern, value string) bool {
	if pattern == "*" {
		return true
	}
	star := strings.IndexByte(pattern, '*')
	if star < 0 {
		return pattern == value
	}
	if !strings.HasPrefix(value, pattern[:star]) {
		return false
	}
	value, pattern = value[star:], pattern[star+1:]
	for {
		next := strings.IndexByte(pattern, '*')
		if next < 0 {
			return strings.HasSuffix(value, pattern)
		}
		i := strings.Index(value, pattern[:next])
		if i < 0 {
			return false
		}
		value, pattern = value[i+next:], pattern[next+1:]
	}
}

// matchAny: an absent value only matches the pattern "*".
func matchAny(patterns []string, values ...string) (string, bool) {
	if len(patterns) == 0 {
		return "", true
	}
	some := false
	for _, v := range values {
		if v == "" {
			continue
		}
		some = true
		for _, p := range patterns {
			if Match(p, v) {
				return v, true
			}
		}
	}
	if !some {
		for _, p := range patterns {
			if p == "*" {
				return "", true
			}
		}
	}
	return "", false
}

// inScope reports whether the attachment's scope covers the request, and why.
func inScope(a *Attachment, ctx *Context) (string, bool) {
	if a.Global() {
		return "scope:*", true
	}
	var why []string
	tag := ""
	if len(a.Tags) > 0 {
		found := false
		for _, t := range ctx.Tags {
			for _, p := range a.Tags {
				if Match(p, t) {
					tag, found = t, true
					break
				}
			}
			if found {
				break
			}
		}
		if !found {
			return "", false
		}
		why = append(why, "tag:"+tag)
	}
	v, ok := matchAny(a.Teams, ctx.TeamAlias, ctx.TeamID)
	if !ok {
		return "", false
	}
	if len(a.Teams) > 0 && v != "" {
		why = append(why, "team:"+v)
	}
	if v, ok = matchAny(a.Keys, ctx.KeyAlias); !ok {
		return "", false
	}
	if len(a.Keys) > 0 && v != "" {
		why = append(why, "key:"+v)
	}
	if v, ok = matchAny(a.Models, ctx.Model, ctx.Group); !ok {
		return "", false
	}
	if len(a.Models) > 0 && v != "" {
		why = append(why, "model:"+v)
	}
	if len(why) == 0 {
		return "scope:default", true
	}
	return strings.Join(why, "+"), true
}

// chain returns the inheritance chain of c, root first. truncated says why it is shorter than declared.
func (e *Engine) chain(c *compiled) (out []*compiled, truncated string) {
	seen := map[string]bool{}
	for cur := c; ; {
		if seen[cur.Name] {
			truncated = "cycle"
			break
		}
		seen[cur.Name] = true
		out = append(out, cur)
		if cur.Inherit == "" {
			break
		}
		if len(out) >= maxChain {
			truncated = "too_deep"
			break
		}
		parent, ok := e.byName[cur.Inherit]
		if !ok {
			truncated = "missing_parent"
			break
		}
		cur = parent
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out, truncated
}

// resolvePolicy computes what one policy contributes; ok is false when no member of its chain applies.
func (e *Engine) resolvePolicy(c *compiled, ctx *Context) (Applied, bool) {
	chain, trunc := e.chain(c)
	ap := Applied{Policy: c.Name, PolicyID: c.ID, Truncated: trunc, Chain: make([]ChainStep, 0, len(chain))}
	set := map[string]bool{}
	any := false
	for _, m := range chain {
		step := ChainStep{Policy: m.Name}
		if !m.holds(ctx) {
			step.Reason = "condition"
			ap.Chain = append(ap.Chain, step)
			continue
		}
		any = true
		step.Applied = true
		for _, g := range m.Add {
			if !set[g] {
				set[g] = true
				step.Added = append(step.Added, g)
			}
		}
		for _, g := range m.Remove {
			if set[g] {
				delete(set, g)
				step.Removed = append(step.Removed, g)
			}
		}
		ap.Chain = append(ap.Chain, step)
	}
	if !any {
		return ap, false
	}
	ap.Guardrails = make([]string, 0, len(set))
	for g := range set {
		ap.Guardrails = append(ap.Guardrails, g)
	}
	sort.Strings(ap.Guardrails)
	return ap, true
}

func cacheKey(ctx *Context, named []Named) (string, bool) {
	n := len(ctx.TeamAlias) + len(ctx.TeamID) + len(ctx.KeyAlias) + len(ctx.Model) + len(ctx.Group) + 8
	for _, t := range ctx.Tags {
		n += len(t) + 1
	}
	for i := range named {
		n += len(named[i].Name) + len(named[i].Via) + 3
	}
	if n > maxCacheKey {
		return "", false
	}
	var b strings.Builder
	b.Grow(n + 16)
	for _, s := range [...]string{ctx.TeamAlias, ctx.TeamID, ctx.KeyAlias, ctx.Model, ctx.Group} {
		b.WriteString(strconv.Itoa(len(s)))
		b.WriteByte(':')
		b.WriteString(s)
	}
	b.WriteByte('|')
	for _, t := range ctx.Tags {
		b.WriteString(strconv.Itoa(len(t)))
		b.WriteByte(':')
		b.WriteString(t)
	}
	b.WriteByte('|')
	for i := range named {
		if named[i].ByID {
			b.WriteByte('#')
		}
		b.WriteString(strconv.Itoa(len(named[i].Name)))
		b.WriteByte(':')
		b.WriteString(named[i].Name)
		b.WriteString(named[i].Via)
		b.WriteByte(';')
	}
	return b.String(), true
}

// Resolve computes the policy guardrails of one request. The result is cached per engine (bounded) and
// shared: callers must not modify it. A nil engine resolves to an empty result.
func (e *Engine) Resolve(ctx Context, named []Named) *Resolution {
	if e == nil || len(e.atts) == 0 && len(named) == 0 {
		return &empty
	}
	key, cacheable := cacheKey(&ctx, named)
	if cacheable {
		e.mu.RLock()
		r := e.cache[key]
		e.mu.RUnlock()
		if r != nil {
			return r
		}
	}
	r := e.resolve(&ctx, named)
	if cacheable {
		e.mu.Lock()
		if e.cache == nil || len(e.cache) >= maxCache { // bounded: request tags are caller-chosen
			e.cache = make(map[string]*Resolution, 64)
		}
		e.cache[key] = r
		e.mu.Unlock()
	}
	return r
}

var empty Resolution

func (e *Engine) resolve(ctx *Context, named []Named) *Resolution {
	res := &Resolution{}
	type hit struct {
		a   *Attachment
		via string
		ap  Applied
	}
	var regular, defaults []hit
	for _, a := range e.atts { // already in order
		via, ok := inScope(a, ctx)
		if !ok {
			continue
		}
		c, exists := e.byName[a.Policy]
		if !exists {
			continue
		}
		ap, applies := e.resolvePolicy(c, ctx)
		if !applies {
			continue
		}
		if a.Default {
			defaults = append(defaults, hit{a, "default:" + via, ap})
		} else {
			regular = append(regular, hit{a, via, ap})
		}
	}
	hits := regular
	if len(hits) == 0 {
		hits = defaults
	}
	seen := map[string]bool{}
	union := map[string]bool{}
	add := func(ap Applied) {
		seen[ap.Policy] = true
		for _, g := range ap.Guardrails {
			union[g] = true
		}
		res.Policies = append(res.Policies, ap)
	}
	for _, h := range hits {
		if seen[h.a.Policy] { // the first (highest priority / broadest) attachment of a policy names it
			continue
		}
		h.ap.Via, h.ap.AttachmentID = h.via, h.a.ID
		add(h.ap)
	}
	for _, n := range named {
		var c *compiled
		if n.ByID {
			c = e.byID[n.Name]
		} else {
			c = e.byName[n.Name]
		}
		if c == nil {
			res.Unknown = append(res.Unknown, n)
			continue
		}
		if !n.ByID && seen[c.Name] {
			continue
		}
		ap, applies := e.resolvePolicy(c, ctx)
		if !applies {
			continue
		}
		ap.Via = n.Via
		if n.ByID {
			// A version named by id is resolved as that version; its ancestors are the versions in force.
			ap.Via = n.Via + ":version"
		}
		add(ap)
	}
	res.Guardrails = make([]string, 0, len(union))
	for g := range union {
		res.Guardrails = append(res.Guardrails, g)
	}
	sort.Strings(res.Guardrails)
	return res
}

// ResolvePolicy resolves one policy on its own (no attachments): with ctx nil conditions are not evaluated,
// as when a policy is displayed.
func (e *Engine) ResolvePolicy(name string, ctx *Context) (Applied, bool) {
	if e == nil {
		return Applied{}, false
	}
	c, ok := e.byName[name]
	if !ok {
		return Applied{}, false
	}
	if ctx == nil {
		return e.resolveUnconditional(c), true
	}
	ap, _ := e.resolvePolicy(c, ctx)
	return ap, true
}

// ResolveID is ResolvePolicy for a version id, without conditions.
func (e *Engine) ResolveID(id string) (Applied, bool) {
	if e == nil {
		return Applied{}, false
	}
	c, ok := e.byID[id]
	if !ok {
		return Applied{}, false
	}
	return e.resolveUnconditional(c), true
}

func (e *Engine) resolveUnconditional(c *compiled) Applied {
	chain, trunc := e.chain(c)
	ap := Applied{Policy: c.Name, PolicyID: c.ID, Truncated: trunc}
	set := map[string]bool{}
	for _, m := range chain {
		step := ChainStep{Policy: m.Name, Applied: true}
		for _, g := range m.Add {
			if !set[g] {
				set[g] = true
				step.Added = append(step.Added, g)
			}
		}
		for _, g := range m.Remove {
			if set[g] {
				delete(set, g)
				step.Removed = append(step.Removed, g)
			}
		}
		ap.Chain = append(ap.Chain, step)
	}
	ap.Guardrails = make([]string, 0, len(set))
	for g := range set {
		ap.Guardrails = append(ap.Guardrails, g)
	}
	sort.Strings(ap.Guardrails)
	return ap
}

// Children lists the policies in force that inherit directly from name.
func (e *Engine) Children(name string) []string {
	if e == nil {
		return nil
	}
	var out []string
	for n, c := range e.byName {
		if c.Inherit == name {
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out
}

// References lists the policies in force (and versions loaded by id) whose add list names the guardrail.
func (e *Engine) References(guardrail string) []string {
	if e == nil {
		return nil
	}
	seen := map[string]bool{}
	for _, c := range e.byID {
		for _, g := range c.Add {
			if g == guardrail {
				seen[c.Name] = true
			}
		}
	}
	for n, c := range e.byName {
		for _, g := range c.Add {
			if g == guardrail {
				seen[n] = true
			}
		}
	}
	out := make([]string, 0, len(seen))
	for n := range seen {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// WouldCycle reports whether giving policy `name` the parent `inherit` creates an inheritance cycle among the
// policies in force.
func (e *Engine) WouldCycle(name, inherit string) bool {
	seen := map[string]bool{name: true}
	for cur := inherit; cur != ""; {
		if seen[cur] {
			return true
		}
		seen[cur] = true
		if e == nil {
			return false
		}
		c, ok := e.byName[cur]
		if !ok {
			return false
		}
		cur = c.Inherit
	}
	return false
}
