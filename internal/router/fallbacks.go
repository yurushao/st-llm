package router

// FallbackGroups lists the model groups the router would turn to when the group serving model cannot answer
// an ordinary failure: the configured router.fallbacks of the model (or of its group), else
// router.default_fallbacks. Names that resolve to no group and the group itself are left out.
func (r *Router) FallbackGroups(model string) []string {
	snap := r.snap.Load()
	g, _, ok := snap.resolve(model)
	if !ok {
		return nil
	}
	chain := fallbacksFor(snap.raw.Fallbacks, model, g.name)
	if len(chain) == 0 {
		chain = snap.raw.DefaultFallbacks
	}
	var out []string
	for _, name := range chain {
		if fg, _, ok := snap.resolve(name); ok && fg != g {
			out = append(out, fg.name)
		}
	}
	return out
}
