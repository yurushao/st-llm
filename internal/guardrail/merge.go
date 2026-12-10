package guardrail

import "fmt"

// Merge combines several compiled engines into one, keeping their order (the guardrails of the first
// engine run first). It is how guardrails defined in the configuration file and guardrails registered
// at runtime are served as one engine while being compiled — and failing — independently. Nil engines
// are skipped; a guardrail name present in more than one engine is an error.
func Merge(engines ...*Engine) (*Engine, error) {
	out := &Engine{byName: map[string]int{}}
	for _, e := range engines {
		if e == nil {
			continue
		}
		for _, g := range e.guards {
			if _, dup := out.byName[g.name]; dup {
				return nil, fmt.Errorf("guardrail %s: 名称重复", g.name)
			}
			out.byName[g.name] = len(out.guards)
			out.guards = append(out.guards, g)
			out.names = append(out.names, g.name)
		}
	}
	var def []*guard
	for _, g := range out.guards {
		if g.defaultOn {
			def = append(def, g)
		}
	}
	out.def = newSet(def)
	return out, nil
}

// Has reports whether the engine holds a guardrail with this name.
func (e *Engine) Has(name string) bool {
	if e == nil {
		return false
	}
	_, ok := e.byName[name]
	return ok
}

// Only returns a set holding just the named guardrail (whatever its default_on), or nil when there is
// no such guardrail. It serves "try this guardrail on a text" tooling; requests use Select.
func (e *Engine) Only(name string) *Set {
	if e == nil {
		return nil
	}
	i, ok := e.byName[name]
	if !ok {
		return nil
	}
	return newSet([]*guard{e.guards[i]})
}
