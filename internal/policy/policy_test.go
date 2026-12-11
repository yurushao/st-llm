package policy

import (
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"
)

func ip(i int) *int { return &i }

func names(r *Resolution) string { return strings.Join(r.Names(), ",") }

func TestMatch(t *testing.T) {
	for _, c := range []struct {
		pat, val string
		want     bool
	}{
		{"*", "", true}, {"*", "x", true}, {"a", "a", true}, {"a", "ab", false}, {"a*", "a", true}, {"a*", "abc", true},
		{"a*", "ba", false}, {"*a", "ba", true}, {"*a", "ab", false}, {"a*c", "abc", true}, {"a*c", "ac", true},
		{"a*c", "abcd", false}, {"a*a", "a", false}, {"a*a", "aa", true}, {"a*b*c", "aXbYc", true}, {"a*b*c", "acb", false},
		{"**", "x", true}, {"health-*", "health-team", true}, {"health-*", "Health-team", false}, {"", "", true}, {"", "a", false},
	} {
		if got := Match(c.pat, c.val); got != c.want {
			t.Errorf("Match(%q, %q) = %v, want %v", c.pat, c.val, got, c.want)
		}
	}
}

func TestInheritanceConditionsAndRemove(t *testing.T) {
	e := Build([]Policy{
		{Name: "base", Add: []string{"pii", "secrets"}},
		{Name: "child", Inherit: "base", Add: []string{"toxicity"}, Remove: []string{"secrets"}, Models: []string{"gpt-4.*"}},
		{Name: "grand", Inherit: "child", Add: []string{"secrets", "audit"}},
		{Name: "only-cond", Add: []string{"x"}, Models: []string{"claude"}},
	}, nil, []Attachment{
		{ID: "a1", Policy: "child", Teams: []string{"health-*"}},
		{ID: "a2", Policy: "only-cond", Scope: "*"},
		{ID: "a3", Policy: "grand", Keys: []string{"k1"}},
	})
	if w := e.Warnings(); len(w) != 0 {
		t.Fatalf("warnings: %v", w)
	}
	// child condition holds: base + toxicity - secrets
	r := e.Resolve(Context{TeamAlias: "health-a", Model: "gpt-4o"}, nil)
	if got := strings.Join(r.Guardrails, ","); got != "pii,toxicity" {
		t.Fatalf("guardrails = %s", got)
	}
	// child condition fails: the unconditional parent still applies, and the child's remove does not
	r = e.Resolve(Context{TeamAlias: "health-a", Model: "llama"}, nil)
	if got := strings.Join(r.Guardrails, ","); got != "pii,secrets" {
		t.Fatalf("guardrails = %s", got)
	}
	if c := r.Policies[0].Chain; len(c) != 2 || !c[0].Applied || c[1].Applied || c[1].Reason != "condition" {
		t.Fatalf("chain = %+v", c)
	}
	// the condition also holds on the resolved group
	r = e.Resolve(Context{TeamAlias: "health-a", Model: "my-alias", Group: "gpt-4-turbo"}, nil)
	if got := strings.Join(r.Guardrails, ","); got != "pii,toxicity" {
		t.Fatalf("guardrails by group = %s", got)
	}
	// a policy whose whole chain is conditional and fails does not apply at all
	r = e.Resolve(Context{Model: "gpt-4o"}, nil)
	if len(r.Policies) != 0 || len(r.Guardrails) != 0 {
		t.Fatalf("unexpected: %+v", r)
	}
	r = e.Resolve(Context{Model: "claude"}, nil)
	if names(r) != "only-cond" || r.Policies[0].Via != "scope:*" {
		t.Fatalf("got %+v", r.Policies)
	}
	// grandchild re-adds what its parent removed; no model: the conditional middle member is skipped
	r = e.Resolve(Context{KeyAlias: "k1"}, nil)
	if got := strings.Join(r.Guardrails, ","); got != "audit,pii,secrets" {
		t.Fatalf("grand = %s", got)
	}
	r = e.Resolve(Context{KeyAlias: "k1", Model: "gpt-4"}, nil)
	if got := strings.Join(r.Guardrails, ","); got != "audit,pii,secrets,toxicity" {
		t.Fatalf("grand with model = %s", got)
	}
	// remove never reaches another policy's guardrails: union across policies
	e2 := Build([]Policy{{Name: "p1", Add: []string{"g"}}, {Name: "p2", Remove: []string{"g"}}}, nil,
		[]Attachment{{ID: "1", Policy: "p1", Scope: "*"}, {ID: "2", Policy: "p2", Scope: "*"}})
	if r := e2.Resolve(Context{}, nil); strings.Join(r.Guardrails, ",") != "g" {
		t.Fatalf("remove crossed policies: %+v", r)
	}
}

func TestScopes(t *testing.T) {
	e := Build([]Policy{{Name: "p", Add: []string{"g"}}}, nil, []Attachment{
		{ID: "t", Policy: "p", Teams: []string{"team-a"}, Models: []string{"gpt-*"}},
	})
	for _, c := range []struct {
		ctx  Context
		want bool
	}{
		{Context{TeamAlias: "team-a", Model: "gpt-4"}, true},
		{Context{TeamID: "team-a", Model: "gpt-4"}, true}, // by id
		{Context{TeamAlias: "team-a", Model: "claude"}, false},
		{Context{TeamAlias: "team-a", Model: "alias", Group: "gpt-4"}, true},
		{Context{TeamAlias: "team-b", Model: "gpt-4"}, false},
		{Context{Model: "gpt-4"}, false},      // no team: only "*" matches
		{Context{TeamAlias: "team-a"}, false}, // no model
	} {
		if got := len(e.Resolve(c.ctx, nil).Policies) == 1; got != c.want {
			t.Errorf("%+v: applied = %v, want %v", c.ctx, got, c.want)
		}
	}
	// absent values match "*"
	e = Build([]Policy{{Name: "p", Add: []string{"g"}}}, nil, []Attachment{{ID: "t", Policy: "p", Teams: []string{"*"}, Keys: []string{"*"}}})
	if len(e.Resolve(Context{}, nil).Policies) != 1 {
		t.Fatal(`"*" must match an absent value`)
	}
	// tags: any tag against any pattern; without request tags a tag-scoped attachment does not match
	e = Build([]Policy{{Name: "p", Add: []string{"g"}}}, nil, []Attachment{{ID: "t", Policy: "p", Tags: []string{"health-*", "pci"}}})
	if len(e.Resolve(Context{}, nil).Policies) != 0 || len(e.Resolve(Context{Tags: []string{"x"}}, nil).Policies) != 0 {
		t.Fatal("tag scope matched without a matching tag")
	}
	r := e.Resolve(Context{Tags: []string{"x", "health-eu"}}, nil)
	if len(r.Policies) != 1 || r.Policies[0].Via != "tag:health-eu" {
		t.Fatalf("got %+v", r.Policies)
	}
}

func TestDefaultsPriorityAndDedup(t *testing.T) {
	e := Build([]Policy{{Name: "fallback", Add: []string{"f"}}, {Name: "team", Add: []string{"t"}}, {Name: "first", Add: []string{"a"}}}, nil,
		[]Attachment{
			{ID: "d", Policy: "fallback", Scope: "*", Default: true},
			{ID: "t", Policy: "team", Teams: []string{"x"}},
			{ID: "t2", Policy: "team", Scope: "*", Priority: ip(5)},
			{ID: "p", Policy: "first", Teams: []string{"x"}, Priority: ip(1)},
		})
	// nothing else in scope... the global attachment t2 always is, so the default never applies here
	r := e.Resolve(Context{TeamAlias: "y"}, nil)
	if names(r) != "team" || r.Policies[0].AttachmentID != "t2" {
		t.Fatalf("got %+v", r.Policies)
	}
	// priority order, each policy once (its first attachment)
	r = e.Resolve(Context{TeamAlias: "x"}, nil)
	if names(r) != "first,team" || r.Policies[1].AttachmentID != "t2" {
		t.Fatalf("got %+v", r.Policies)
	}
	e = Build([]Policy{{Name: "fallback", Add: []string{"f"}}, {Name: "team", Add: []string{"t"}}}, nil,
		[]Attachment{{ID: "d", Policy: "fallback", Scope: "*", Default: true}, {ID: "t", Policy: "team", Teams: []string{"x"}}})
	if r := e.Resolve(Context{TeamAlias: "y"}, nil); names(r) != "fallback" || r.Policies[0].Via != "default:scope:*" {
		t.Fatalf("default not applied: %+v", r.Policies)
	}
	if r := e.Resolve(Context{TeamAlias: "x"}, nil); names(r) != "team" {
		t.Fatalf("default applied next to a regular attachment: %+v", r.Policies)
	}
}

func TestCyclesMissingParentsAndUnknown(t *testing.T) {
	e := Build([]Policy{
		{Name: "a", Inherit: "b", Add: []string{"ga"}},
		{Name: "b", Inherit: "c", Add: []string{"gb"}},
		{Name: "c", Inherit: "a", Add: []string{"gc"}},
		{Name: "orphan", Inherit: "gone", Add: []string{"go"}},
		{Name: "self", Inherit: "self", Add: []string{"gs"}},
	}, nil, []Attachment{
		{ID: "1", Policy: "a", Scope: "*"}, {ID: "2", Policy: "orphan", Scope: "*"}, {ID: "3", Policy: "self", Scope: "*"},
		{ID: "4", Policy: "nope", Scope: "*"},
	})
	if len(e.Warnings()) < 5 {
		t.Fatalf("expected warnings for cycles, the missing parent and the dangling attachment: %v", e.Warnings())
	}
	r := e.Resolve(Context{}, nil)
	if got := strings.Join(r.Guardrails, ","); got != "ga,gb,gc,go,gs" {
		t.Fatalf("guardrails = %s", got)
	}
	for _, ap := range r.Policies {
		if ap.Truncated == "" {
			t.Errorf("%s: truncation not reported", ap.Policy)
		}
	}
	if !e.WouldCycle("x", "x") || !e.WouldCycle("c", "a") || e.WouldCycle("new", "orphan") {
		t.Fatal("WouldCycle")
	}
	// named policies
	r = e.Resolve(Context{}, []Named{{Name: "nope", Via: "request"}, {Name: "missing-id", ByID: true, Via: "request"}})
	if len(r.Unknown) != 2 {
		t.Fatalf("unknown = %+v", r.Unknown)
	}
	// a deep but legal chain is bounded
	var ps []Policy
	for i := 0; i < 200; i++ {
		p := Policy{Name: fmt.Sprintf("p%d", i), Add: []string{fmt.Sprintf("g%d", i)}}
		if i > 0 {
			p.Inherit = fmt.Sprintf("p%d", i-1)
		}
		ps = append(ps, p)
	}
	deep := Build(ps, nil, []Attachment{{ID: "1", Policy: "p199", Scope: "*"}})
	r = deep.Resolve(Context{}, nil)
	if len(r.Policies) != 1 || r.Policies[0].Truncated != "too_deep" || len(r.Guardrails) != maxChain {
		t.Fatalf("deep chain: truncated=%q guardrails=%d", r.Policies[0].Truncated, len(r.Guardrails))
	}
}

func TestNamedVersionsAndCache(t *testing.T) {
	e := Build([]Policy{{ID: "v1", Name: "p", Add: []string{"old"}}, {ID: "b1", Name: "base", Add: []string{"b"}}},
		[]Policy{{ID: "v2", Name: "p", Inherit: "base", Add: []string{"new"}}}, nil)
	if e.HasAttachments() || e.Empty() {
		t.Fatal("engine with policies but no attachments")
	}
	if r := e.Resolve(Context{}, nil); len(r.Policies) != 0 {
		t.Fatal("a policy without attachment must not apply")
	}
	r := e.Resolve(Context{}, []Named{{Name: "p", Via: "key"}})
	if strings.Join(r.Guardrails, ",") != "old" || r.Policies[0].Via != "key" {
		t.Fatalf("named: %+v", r)
	}
	r = e.Resolve(Context{}, []Named{{Name: "v2", ByID: true, Via: "request"}})
	if strings.Join(r.Guardrails, ",") != "b,new" || r.Policies[0].Via != "request:version" {
		t.Fatalf("by id: %+v", r)
	}
	// cached results are the same object; distinct contexts never collide
	a1 := e.Resolve(Context{TeamAlias: "ab", KeyAlias: "c"}, []Named{{Name: "p", Via: "key"}})
	a2 := e.Resolve(Context{TeamAlias: "ab", KeyAlias: "c"}, []Named{{Name: "p", Via: "key"}})
	b := e.Resolve(Context{TeamAlias: "a", KeyAlias: "bc"}, []Named{{Name: "p", Via: "key"}})
	if a1 != a2 || a1 == b {
		t.Fatal("cache identity")
	}
	// the cache is bounded
	for i := 0; i < 3*maxCache; i++ {
		e.Resolve(Context{Tags: []string{fmt.Sprint(i)}}, []Named{{Name: "p", Via: "key"}})
	}
	if len(e.cache) > maxCache {
		t.Fatalf("cache grew to %d", len(e.cache))
	}
	// over-long contexts are resolved without being cached
	long := strings.Repeat("x", maxCacheKey)
	n := len(e.cache)
	e.Resolve(Context{Model: long}, []Named{{Name: "p", Via: "key"}})
	if len(e.cache) != n {
		t.Fatal("over-long key cached")
	}
	var nilEngine *Engine
	if r := nilEngine.Resolve(Context{}, nil); len(r.Guardrails) != 0 || !nilEngine.Empty() {
		t.Fatal("nil engine")
	}
}

func TestConditionPatterns(t *testing.T) {
	e := Build([]Policy{
		{Name: "exact", Add: []string{"e"}, Models: []string{"gpt-4"}},
		{Name: "list", Add: []string{"l"}, Models: []string{"a", "b.*"}},
		{Name: "literal", Add: []string{"x"}, Models: []string{"weird(model"}}, // not a valid expression: literal only
		{Name: "anchored", Add: []string{"n"}, Models: []string{"gpt|claude"}},
	}, nil, []Attachment{{ID: "1", Policy: "exact", Scope: "*"}, {ID: "2", Policy: "list", Scope: "*"},
		{ID: "3", Policy: "literal", Scope: "*"}, {ID: "4", Policy: "anchored", Scope: "*"}})
	if len(e.Warnings()) != 1 {
		t.Fatalf("warnings: %v", e.Warnings())
	}
	for model, want := range map[string]string{
		"gpt-4": "e", "gpt-4o": "", "a": "l", "bcd": "l", "xb": "", "weird(model": "x", "gpt": "n", "claude": "n",
		"gpt-claude": "", "xgpt": "", "": "",
	} {
		if got := strings.Join(e.Resolve(Context{Model: model}, nil).Guardrails, ","); got != want {
			t.Errorf("model %q: %q, want %q", model, got, want)
		}
	}
}

func TestDeterministicAndConcurrent(t *testing.T) {
	var ps []Policy
	var as []Attachment
	for i := 0; i < 50; i++ {
		ps = append(ps, Policy{Name: fmt.Sprintf("p%02d", i), Add: []string{fmt.Sprintf("g%d", i%7), fmt.Sprintf("h%d", i)}})
		as = append(as, Attachment{ID: fmt.Sprintf("a%02d", i), Policy: fmt.Sprintf("p%02d", i), Teams: []string{fmt.Sprintf("t%d*", i%5)}})
	}
	want := Build(ps, nil, as).resolve(&Context{TeamAlias: "t3x"}, nil)
	for i := 0; i < 20; i++ {
		got := Build(ps, nil, as).resolve(&Context{TeamAlias: "t3x"}, nil)
		if !reflect.DeepEqual(got, want) {
			t.Fatal("resolution differs between builds")
		}
	}
	e := Build(ps, nil, as)
	var wg sync.WaitGroup
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 500; i++ {
				r := e.Resolve(Context{TeamAlias: fmt.Sprintf("t%dx", i%5), Tags: []string{fmt.Sprint(i % 37)}}, nil)
				if len(r.Policies) != 10 {
					t.Errorf("got %d policies", len(r.Policies))
					return
				}
			}
		}(g)
	}
	wg.Wait()
}

func BenchmarkResolveCached(b *testing.B) {
	e := Build([]Policy{{Name: "base", Add: []string{"pii"}}, {Name: "p", Inherit: "base", Add: []string{"x"}}}, nil,
		[]Attachment{{ID: "1", Policy: "p", Scope: "*"}})
	ctx := Context{TeamAlias: "team", TeamID: "team-id", KeyAlias: "key", Model: "gpt-4o", Group: "gpt-4o"}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		e.Resolve(ctx, nil)
	}
}
