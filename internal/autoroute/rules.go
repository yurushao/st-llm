package autoroute

import "strings"

// route evaluates the rules in order; the first whose conditions all hold wins. Keyword and regex
// conditions look at the caller's current ask only, capped at MaxScanChars. Nothing is parsed or
// compiled here.
func (c *RulesConfig) route(in *Input, dec *Decision) {
	var scan, lower string
	prepared := false
	for i := range c.Rules {
		r := &c.Rules[i]
		if r.MinPromptTokens > 0 && in.EstTokens < r.MinPromptTokens {
			continue
		}
		if r.MaxPromptTokens > 0 && in.EstTokens > r.MaxPromptTokens {
			continue
		}
		if r.HasImages != nil && *r.HasImages != in.HasImages {
			continue
		}
		if r.HasTools != nil && *r.HasTools != in.HasTools {
			continue
		}
		if len(r.kw) > 0 || len(r.re) > 0 {
			if !prepared {
				scan = cutUTF8(in.Ask, c.MaxScanChars)
				lower = strings.ToLower(scan)
				prepared = true
			}
			if !r.textMatch(scan, lower) {
				continue
			}
		}
		dec.Via, dec.Target, dec.Reason = ViaRule, r.Model, r.Name
		dec.ContextWindowFallbacks = without(firstNonEmptyList(r.ContextWindowFallbacks, c.ContextWindowFallbacks), r.Model)
		return
	}
	dec.Via, dec.Target, dec.Reason = ViaDefault, c.DefaultModel, "no_rule_matched"
	dec.ContextWindowFallbacks = without(c.ContextWindowFallbacks, c.DefaultModel)
}

func (r *Rule) textMatch(scan, lower string) bool {
	if scan == "" {
		return false
	}
	if _, ok := firstMatch(r.kw, lower); ok {
		return true
	}
	for _, re := range r.re {
		if re.MatchString(scan) {
			return true
		}
	}
	return false
}

func firstNonEmptyList(a, b []string) []string {
	if len(a) > 0 {
		return a
	}
	return b
}

// without returns list minus name (the list itself when name does not occur).
func without(list []string, name string) []string {
	for i, v := range list {
		if v == name {
			out := make([]string, 0, len(list)-1)
			out = append(out, list[:i]...)
			for _, w := range list[i+1:] {
				if w != name {
					out = append(out, w)
				}
			}
			return out
		}
	}
	return list
}
