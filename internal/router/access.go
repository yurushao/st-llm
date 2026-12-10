package router

import "sort"

// Model access groups: a deployment may be tagged with group names (model_info.access_groups). A group grants
// the model group (public model name) of every deployment tagged with it.

func buildAccess(all []*entry) map[string]map[string]int {
	var out map[string]map[string]int
	for _, e := range all {
		for _, name := range e.dep.AccessGroups {
			if name == "" {
				continue
			}
			if out == nil {
				out = map[string]map[string]int{}
			}
			if out[name] == nil {
				out[name] = map[string]int{}
			}
			out[name][e.dep.ModelName]++
		}
	}
	return out
}

// AccessGroupGrants reports whether the access group called name contains a deployment of the model group.
func (r *Router) AccessGroupGrants(name, group string) bool {
	return r.snap.Load().access[name][group] > 0
}

// AccessGroup lists the model groups of an access group (sorted) and the number of deployments tagged with it.
func (r *Router) AccessGroup(name string) (groups []string, deployments int) {
	for g, n := range r.snap.Load().access[name] {
		groups = append(groups, g)
		deployments += n
	}
	sort.Strings(groups)
	return groups, deployments
}

// AccessGroupNames lists every access group that has at least one deployment, sorted.
func (r *Router) AccessGroupNames() []string {
	access := r.snap.Load().access
	out := make([]string, 0, len(access))
	for name := range access {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}
