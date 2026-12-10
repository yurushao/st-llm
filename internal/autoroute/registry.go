package autoroute

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
)

// How a decision was reached.
const (
	ViaRule       = "rule"
	ViaSemantic   = "semantic"
	ViaComplexity = "complexity"
	ViaDefault    = "default"
)

// Failure classes of a routing step (Decision.Degraded). The set is closed: it labels a metric.
const (
	FailTimeout     = "timeout"
	FailEmbedding   = "embedding_error"
	FailBadVectors  = "bad_vectors"
	FailClassifier  = "classifier_error"
	FailCircuitOpen = "circuit_open"
	FailRateLimited = "rate_limited"
	FailBlocked     = "blocked"
	FailNoDefault   = "no_default"
)

// Error lets a dependency (Deps) say why a helper call could not be made.
type Error struct {
	Class string // Fail*
	Err   error
}

func (e *Error) Error() string {
	if e.Err != nil {
		return e.Class + ": " + e.Err.Error()
	}
	return e.Class
}

func (e *Error) Unwrap() error { return e.Err }

// failClass maps an error of a helper call to a failure class.
func failClass(err error, fallback string) string {
	var e *Error
	if errors.As(err, &e) && e.Class != "" {
		return e.Class
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return FailTimeout
	}
	return fallback
}

// Deps are the gateway services a router may use while deciding. Every function may be nil when the
// variant does not need it.
type Deps struct {
	// EmbedAsk embeds the caller's ask with the model group (billed to the caller, like LiteLLM).
	EmbedAsk func(ctx context.Context, model, text string) ([]float32, error)
	// EmbedRoutes embeds a router's own example utterances. It is called from a background goroutine that
	// outlives the request, so it must not depend on request state.
	EmbedRoutes func(ctx context.Context, model string, texts []string) ([][]float32, error)
	// EmbeddingSig identifies the current deployments of the embedding model group: cached utterance
	// vectors are recomputed when it changes.
	EmbeddingSig string
	// CacheScope isolates cached ask embeddings between tenants.
	CacheScope string
	// Classify asks the classifier model group for a verdict and returns the reply text.
	Classify func(ctx context.Context, model, system, user string, maxTokens int) (string, error)
	// Allowed reports whether the caller may call a model; it only orders the choice inside a tier pool.
	// The authoritative access check on the chosen model is the caller's (nil = all allowed).
	Allowed func(model string) bool
}

// Decision is the outcome of routing one request.
type Decision struct {
	Router string // the auto-router's public model name
	Kind   string // Kind*
	Via    string // Via*
	Target string // chosen model group; "" only when the router has no usable target at all
	Reason string // short, ASCII, no ';'
	// Degraded names the failure that made the router fall back to its default model ("" = none).
	Degraded string
	// ContextWindowFallbacks are tried when Target refuses the request as too long.
	ContextWindowFallbacks []string
}

// RouteInfo renders the decision for core.SpendLog.RouteInfo (at most 255 bytes).
func (d Decision) RouteInfo() string {
	const max = 255
	clean := func(s string, n int) string {
		s = strings.Map(func(r rune) rune {
			if r == ';' || r < 0x20 || r == 0x7f {
				return '_'
			}
			return r
		}, s)
		return cutUTF8(s, n)
	}
	head := "auto=" + clean(d.Router, 64) + ";via=" + d.Via + ";target=" + clean(d.Target, 64) + ";reason="
	return head + clean(d.Reason, max-len(head))
}

// HeaderValue makes a value safe for a response header: printable ASCII only, bounded.
func HeaderValue(s string) string {
	if len(s) > 200 {
		s = s[:200]
	}
	ok := true
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			ok = false
			break
		}
	}
	if ok {
		return s
	}
	b := []byte(s)
	for i, c := range b {
		if c < 0x20 || c > 0x7e {
			b[i] = '?'
		}
	}
	return string(b)
}

// Marker is a compiled auto-router plus its runtime state.
type Marker struct {
	*Spec
	sem *semanticState
	brk *breaker
	rr  atomic.Uint32
}

func newMarker(s *Spec) *Marker {
	m := &Marker{Spec: s}
	if s.Semantic != nil {
		m.sem = newSemanticState()
	}
	if s.Complexity != nil && s.Complexity.LLM != nil && s.Complexity.LLM.Breaker {
		m.brk = &breaker{cooldown: s.Complexity.LLM.BreakerCooldown}
	}
	return m
}

// Route picks the target model for one request. It never fails: any error inside a routing step yields
// the router's default model with Degraded set.
func (m *Marker) Route(ctx context.Context, in *Input, d *Deps) Decision {
	dec := Decision{Router: m.Name, Kind: m.Kind}
	switch {
	case m.Rules != nil:
		m.Rules.route(in, &dec)
	case m.Complexity != nil:
		m.routeComplexity(ctx, in, d, &dec)
	case m.Semantic != nil:
		m.routeSemantic(ctx, in, d, &dec)
	}
	if dec.Target == "" {
		dec.Via, dec.Target = ViaDefault, m.DefaultModel()
		if dec.Target == "" && dec.Degraded == "" {
			dec.Degraded = FailNoDefault
		}
	}
	return dec
}

// Registry is the immutable set of auto-routers; a new one is built whenever models change.
type Registry struct {
	byName map[string][]*Marker
	list   []*Marker
}

// NewRegistry compiles the specs. Runtime state (cached utterance embeddings, the classifier breaker) of
// routers whose id and fingerprint are unchanged is carried over from old. aliases are gateway-wide model
// aliases (alias -> model name): an alias of a router is indexed under the alias too, so that finding the
// routers of a requested name stays a single map lookup.
func NewRegistry(specs []*Spec, old *Registry, aliases map[string]string) *Registry {
	if len(specs) == 0 {
		return nil
	}
	prev := map[string]*Marker{}
	if old != nil {
		for _, m := range old.list {
			prev[m.ID+"\x00"+m.fingerprint] = m
		}
	}
	r := &Registry{byName: make(map[string][]*Marker, len(specs))}
	for _, s := range specs {
		if s == nil {
			continue
		}
		m := newMarker(s)
		if o := prev[s.ID+"\x00"+s.fingerprint]; o != nil {
			m.sem, m.brk = o.sem, o.brk
			if s.Semantic == nil {
				m.sem = nil
			}
		}
		r.byName[s.Name] = append(r.byName[s.Name], m)
		r.list = append(r.list, m)
	}
	if len(r.list) == 0 {
		return nil
	}
	for alias, target := range aliases {
		if _, own := r.byName[alias]; own || alias == target {
			continue
		}
		if ms := r.byName[target]; len(ms) > 0 && ms[0].Name == target { // one hop: never an alias of an alias
			r.byName[alias] = ms
		}
	}
	return r
}

// Lookup returns the routers registered under a public model name or a gateway-wide alias of one (their
// Name is the model name). Nil-safe; no allocation.
func (r *Registry) Lookup(name string) []*Marker {
	if r == nil {
		return nil
	}
	return r.byName[name]
}

// Markers lists every router, in registration order.
func (r *Registry) Markers() []*Marker {
	if r == nil {
		return nil
	}
	return r.list
}

// TagDefault is the tag of deployments (and routers) that serve requests no other tag matched.
const TagDefault = "default"

// TagsMatch reports whether a deployment's tags admit a request's tags: any overlap (matchAny), or every
// request tag present on the deployment.
func TagsMatch(depTags, reqTags []string, matchAny bool) bool {
	if len(depTags) == 0 || len(reqTags) == 0 {
		return false
	}
	for _, rt := range reqTags {
		found := false
		for _, dt := range depTags {
			if dt == rt {
				found = true
				break
			}
		}
		if found && matchAny {
			return true
		}
		if !found && !matchAny {
			return false
		}
	}
	return !matchAny
}

// HasTag reports whether tags contains tag.
func HasTag(tags []string, tag string) bool {
	for _, t := range tags {
		if t == tag {
			return true
		}
	}
	return false
}

// Select picks the router that handles a request among those sharing one model name. Tags only matter while
// tag filtering is on (otherwise the first router handles everything). With filtering on, in order: a router
// whose tags match the request's; a router tagged "default"; an untagged router; and when every router is
// tagged and none matched: nothing for a tagged request or when the name also has plain deployments (those
// serve), else the first router. This is LiteLLM's order, except that a tagged request is never handed to a
// router that carries only other tags.
//
// consumed are the request tags that selected the router: they have done their job and no longer constrain
// the deployments of the target model.
func Select(markers []*Marker, reqTags []string, filtering, matchAny, hasPlain bool) (m *Marker, consumed []string) {
	if len(markers) == 0 {
		return nil, nil
	}
	if !filtering {
		return markers[0], nil
	}
	if len(reqTags) > 0 {
		for _, c := range markers {
			if TagsMatch(c.Tags, reqTags, matchAny) {
				for _, t := range reqTags {
					if HasTag(c.Tags, t) {
						consumed = append(consumed, t)
					}
				}
				return c, consumed
			}
		}
	}
	for _, c := range markers {
		if HasTag(c.Tags, TagDefault) {
			return c, nil
		}
	}
	// An untagged router takes what no tag claimed.
	for _, c := range markers {
		if len(c.Tags) == 0 {
			return c, nil
		}
	}
	// Every router is tagged and none matched. A tagged request is refused (strict tag semantics: it never
	// reaches a router carrying other tags). An untagged one is served by the plain deployments when the
	// name has any, else by the first router: it is all there is.
	if len(reqTags) > 0 || hasPlain {
		return nil, nil
	}
	return markers[0], nil
}
