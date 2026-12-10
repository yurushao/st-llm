package guardrail

import (
	"strings"
)

// Wire shapes for tool_permission: where requests declare tools and where responses carry tool calls, for
// every API the gateway fronts. The extractors are deliberately format-agnostic — they look for every
// known shape in whatever body they are given — so a request cannot dodge the check by using the tool
// syntax of another API than the endpoint expects.
//
// Requests (ExtractDeclaredTools):
//
//	tools[]         OpenAI chat   {"type":"function","function":{"name"}}, {"type":"custom","custom":{"name"}}
//	                Responses     {"type":"function","name"}, {"type":"custom","name"}, hosted {"type":"web_search"},
//	                              {"type":"mcp","server_label"}, {"type":"namespace","name","tools":[...]}
//	                Anthropic     {"name","input_schema"}, server tools {"type":"bash_20250124","name":"bash"}
//	                Gemini        {"functionDeclarations":[{"name"}]}, hosted {"googleSearch":{}}, {"codeExecution":{}}
//	functions[]     OpenAI legacy {"name"}
//	mcp_servers[]   Anthropic     {"name"}                         (type mcp_toolset)
//	tool_choice, function_call, toolConfig.functionCallingConfig.allowedFunctionNames: a tool forced by name
//	the same keys under extra_body
//
// An entry is judged under every name it carries (top-level name, function.name, custom.name, the MCP
// server label) and, when its name does not already say what kind of tool it is, under its type as well;
// every one of them must be allowed. Entries of a shape none of the above describes are refused.
//
// Responses (ExtractToolCalls): choices[].message.tool_calls[] / function_call (OpenAI chat), content[]
// blocks of type tool_use / server_tool_use / mcp_tool_use (Anthropic), output[] items of type
// function_call / custom_tool_call / mcp_call / mcp_approval_request and the hosted "<kind>_call" items
// (Responses), candidates[].content.parts[].functionCall (Gemini).

// DeclaredTools is what a request declares, with enough position information to remove entries again.
type DeclaredTools struct {
	Refs  []ToolRef
	sites []toolSite // parallel to Refs
}

type toolSite struct {
	layer  int    // 0 = the body, 1 = body.extra_body
	list   string // "tools" | "functions" | "mcp_servers" | "tool_choice" | "function_call" | "tool_config"
	idx    int    // index in the list
	member int    // index in the entry's member list (namespace tools, functionDeclarations); -1 = the entry
	key    string // Gemini keyed tool: the key inside the entry; "" otherwise
}

var toolListKeys = [...]string{"tools", "functions", "mcp_servers"}

func strField(m map[string]any, k string) string {
	s, _ := m[k].(string)
	return s
}

func mapField(m map[string]any, k string) map[string]any {
	v, _ := m[k].(map[string]any)
	return v
}

func listField(m map[string]any, k string) []any {
	v, _ := m[k].([]any)
	return v
}

var declarationKeys = [...]string{"functionDeclarations", "function_declarations"}

// nameIdentifiedTypes are tool types whose entries are identified by their name alone.
var nameIdentifiedTypes = map[string]bool{"function": true, "custom": true, "namespace": true, "mcp": true, "mcp_toolset": true}

var textEditorNames = map[string]bool{"str_replace_editor": true, "str_replace_based_edit_tool": true}

func nameIdentifies(name, typ string) bool {
	stem := typeStem(typ)
	return nameIdentifiedTypes[typ] || name == stem || stem == "text_editor" && textEditorNames[name]
}

func layersOf(body map[string]any) []map[string]any {
	layers := []map[string]any{body}
	if eb := mapField(body, "extra_body"); eb != nil {
		layers = append(layers, eb)
	}
	return layers
}

// ExtractDeclaredTools lists every tool the request declares or forces. It never returns nil.
func ExtractDeclaredTools(body map[string]any) *DeclaredTools {
	d := &DeclaredTools{}
	for li, layer := range layersOf(body) {
		for _, key := range toolListKeys {
			raw, present := layer[key]
			if !present || raw == nil {
				continue
			}
			list, ok := raw.([]any)
			if !ok { // not a list: nothing an upstream could read as tools the gateway understands
				d.add(ToolRef{Unknown: true, Type: key}, toolSite{layer: li, list: key, idx: -1, member: -1})
				continue
			}
			for i, entry := range list {
				d.entry(entry, toolSite{layer: li, list: key, idx: i, member: -1})
			}
		}
		d.forced(layer, li)
	}
	return d
}

func (d *DeclaredTools) add(ref ToolRef, site toolSite) {
	d.Refs = append(d.Refs, ref)
	d.sites = append(d.sites, site)
}

// entry adds the refs of one tools / functions / mcp_servers entry.
func (d *DeclaredTools) entry(entry any, site toolSite) {
	m, ok := entry.(map[string]any)
	if !ok {
		d.add(ToolRef{Unknown: true}, site)
		return
	}
	if site.list == "mcp_servers" {
		d.add(ToolRef{Name: strField(m, "name"), Type: "mcp_toolset"}, site)
		return
	}
	before := len(d.Refs)
	typ := strField(m, "type")
	_, typed := m["type"]
	if typed && typ == "" { // a type that is not a non-empty string
		d.add(ToolRef{Unknown: true}, site)
		return
	}

	// Members: a Responses namespace, Gemini function declarations.
	if typ == "namespace" {
		ns := strField(m, "name")
		for mi, member := range listField(m, "tools") {
			ms := site
			ms.member = mi
			mm, isMap := member.(map[string]any)
			if !isMap {
				d.add(ToolRef{Unknown: true}, ms)
				continue
			}
			names := entryNames(mm)
			if len(names) == 0 {
				if mt := strField(mm, "type"); mt != "" {
					d.add(ToolRef{Type: mt}, ms)
				} else {
					d.add(ToolRef{Unknown: true}, ms)
				}
				continue
			}
			for _, n := range names {
				ref := ToolRef{Name: n, Type: memberType(mm)}
				if ns != "" {
					ref.Name, ref.Alt = ns+"."+n, []string{n}
				}
				d.add(ref, ms)
			}
		}
		if ns != "" && len(d.Refs) == before { // an empty namespace still names something
			d.add(ToolRef{Name: ns, Type: "namespace"}, site)
		}
		if len(d.Refs) == before {
			d.add(ToolRef{Unknown: true}, site)
		}
		return
	}
	for _, dk := range declarationKeys {
		raw, present := m[dk]
		if !present {
			continue
		}
		decls, isList := raw.([]any)
		if !isList {
			d.add(ToolRef{Unknown: true}, site)
			continue
		}
		for mi, decl := range decls {
			ms := site
			ms.member, ms.key = mi, dk
			dm, isMap := decl.(map[string]any)
			if name := strField(dm, "name"); isMap && name != "" {
				d.add(ToolRef{Name: name, Type: "function"}, ms)
			} else {
				d.add(ToolRef{Unknown: true}, ms)
			}
		}
	}

	names := entryNames(m)
	switch {
	case site.list == "functions":
		// A legacy function is a function whatever else the entry claims.
		for _, n := range names {
			d.add(ToolRef{Name: n, Type: "function"}, site)
		}
		if typ != "" && typ != "function" {
			d.add(ToolRef{Type: typ}, site)
		}
	case len(names) > 0:
		nt := typ
		if typ == "" || typ == "custom" && m["input_schema"] != nil && mapField(m, "custom") == nil {
			nt = "function" // an untyped entry, or Anthropic's explicit custom tool
		}
		identified := true
		for _, n := range names {
			d.add(ToolRef{Name: n, Type: nt}, site)
			identified = identified && nameIdentifies(n, nt)
		}
		if !identified {
			d.add(ToolRef{Type: nt}, site)
		}
	case typ != "":
		d.add(ToolRef{Type: typ}, site)
	}

	// Gemini keyed hosted tools: {"googleSearch": {}}, {"codeExecution": {}} — only for entries that are
	// not identified by a type or a name.
	if typ == "" && len(names) == 0 {
		for k := range m {
			if k == declarationKeys[0] || k == declarationKeys[1] {
				continue
			}
			ks := site
			ks.key = k
			if geminiHostedKeys[k] {
				d.add(ToolRef{Type: k}, ks)
			} else { // a key no known API reads as a tool: nobody can vouch for what an upstream makes of it
				d.add(ToolRef{Unknown: true, Type: k}, ks)
			}
		}
	}
	if len(d.Refs) == before {
		d.add(ToolRef{Unknown: true}, site)
	}
}

func memberType(m map[string]any) string {
	if t := strField(m, "type"); t != "" {
		return t
	}
	return "function"
}

// entryNames lists every name an entry carries, each once.
func entryNames(m map[string]any) []string {
	var out []string
	add := func(s string) {
		if s == "" {
			return
		}
		for _, have := range out {
			if have == s {
				return
			}
		}
		out = append(out, s)
	}
	add(strField(m, "name"))
	if f := mapField(m, "function"); f != nil {
		add(strField(f, "name"))
	}
	if c := mapField(m, "custom"); c != nil {
		add(strField(c, "name"))
	}
	switch strField(m, "type") {
	case "mcp":
		add(strField(m, "server_label"))
	case "mcp_toolset":
		add(strField(m, "mcp_server_name"))
	}
	return out
}

// geminiHostedKeys are the keys under which a Gemini tools entry enables a hosted tool.
var geminiHostedKeys = map[string]bool{}

func init() {
	for _, k := range []string{"googleSearch", "googleSearchRetrieval", "codeExecution", "urlContext", "enterpriseWebSearch",
		"retrieval", "googleMaps", "computerUse", "fileSearch"} {
		geminiHostedKeys[k] = true
		var snake []byte
		for i := 0; i < len(k); i++ {
			c := k[i]
			if c >= 'A' && c <= 'Z' {
				snake = append(snake, '_', c+'a'-'A')
			} else {
				snake = append(snake, c)
			}
		}
		geminiHostedKeys[string(snake)] = true
	}
}

var plainChoices = map[string]bool{"": true, "auto": true, "none": true, "required": true, "any": true}

// forced adds the tools a request forces by name: tool_choice, function_call and Gemini's
// allowedFunctionNames.
func (d *DeclaredTools) forced(layer map[string]any, li int) {
	site := toolSite{layer: li, list: "tool_choice", idx: -1, member: -1}
	switch tc := layer["tool_choice"].(type) {
	case string:
		if !plainChoices[tc] {
			d.add(ToolRef{Name: tc, Type: "function"}, site)
		}
	case map[string]any:
		typ := strField(tc, "type")
		switch typ {
		case "allowed_tools":
			holder := tc
			if nested := mapField(tc, "allowed_tools"); nested != nil {
				holder = nested
			}
			for i, e := range listField(holder, "tools") {
				es := site
				es.member = i
				em, ok := e.(map[string]any)
				if !ok {
					d.add(ToolRef{Unknown: true}, es)
					continue
				}
				names := entryNames(em)
				for _, n := range names {
					d.add(ToolRef{Name: n, Type: memberType(em)}, es)
				}
				if len(names) == 0 {
					if et := strField(em, "type"); et != "" {
						d.add(ToolRef{Type: et}, es)
					} else {
						d.add(ToolRef{Unknown: true}, es)
					}
				}
			}
		case "mcp":
			if n := strField(tc, "server_label"); n != "" {
				d.add(ToolRef{Name: n, Type: "mcp"}, site)
			}
			if n := strField(tc, "name"); n != "" {
				d.add(ToolRef{Name: n, Type: "mcp"}, site)
			}
		case "mcp_toolset":
			if n := strField(tc, "mcp_server_name"); n != "" {
				d.add(ToolRef{Name: n, Type: "mcp_toolset"}, site)
			}
		default:
			names := entryNames(tc)
			if nested := mapField(tc, typ); nested != nil { // {"type":"tool","tool":{"name"}}
				if n := strField(nested, "name"); n != "" && (len(names) == 0 || names[0] != n) {
					names = append(names, n)
				}
			}
			for _, n := range names {
				d.add(ToolRef{Name: n, Type: "function"}, site)
			}
			if len(names) == 0 && !plainChoices[typ] && typ != "tool" && typ != "function" && typ != "custom" {
				d.add(ToolRef{Type: typ}, site) // a hosted tool forced by its type
			}
		}
	}
	fsite := toolSite{layer: li, list: "function_call", idx: -1, member: -1}
	switch fc := layer["function_call"].(type) {
	case string:
		if fc != "" && fc != "auto" && fc != "none" {
			d.add(ToolRef{Name: fc, Type: "function"}, fsite)
		}
	case map[string]any:
		if n := strField(fc, "name"); n != "" {
			d.add(ToolRef{Name: n, Type: "function"}, fsite)
		}
	}
	for _, ck := range [...]string{"toolConfig", "tool_config"} {
		cfg := mapField(layer, ck)
		for _, fk := range [...]string{"functionCallingConfig", "function_calling_config"} {
			fcc := mapField(cfg, fk)
			for _, nk := range [...]string{"allowedFunctionNames", "allowed_function_names"} {
				for i, n := range listField(fcc, nk) {
					if s, ok := n.(string); ok && s != "" {
						d.add(ToolRef{Name: s, Type: "function"}, toolSite{layer: li, list: "tool_config", idx: i, member: -1, key: ck + "." + fk + "." + nk})
					}
				}
			}
		}
	}
}

// Strip returns body without the tools the verdict refused (on_disallowed_action: rewrite) and the display
// names of what was removed. Entries are removed as a whole when any of their names was refused; members of
// a namespace or of a functionDeclarations list individually. A tool_choice that can no longer be honoured
// is relaxed. body itself is not modified.
func (d *DeclaredTools) Strip(body map[string]any, v *ToolVerdict) (map[string]any, []string) {
	if v.Allowed() {
		return body, nil
	}
	type entryKey struct {
		layer int
		list  string
		idx   int
	}
	type memberKey struct {
		entryKey
		key    string
		member int
	}
	dropEntry := map[entryKey]bool{}
	dropMember := map[memberKey]bool{}
	dropKey := map[memberKey]bool{}
	deniedNames := map[string]bool{}
	relaxChoice := map[int]bool{}
	relaxFunctionCall := map[int]bool{}
	var removed []string
	for _, den := range v.Denied {
		site := d.sites[den.Index]
		ref := d.Refs[den.Index]
		dup := false
		for _, have := range removed {
			dup = dup || have == den.Tool
		}
		if !dup {
			removed = append(removed, den.Tool)
		}
		if ref.Name != "" {
			deniedNames[ref.Name] = true
		}
		for _, a := range ref.Alt {
			deniedNames[a] = true
		}
		ek := entryKey{site.layer, site.list, site.idx}
		switch {
		case site.list == "tool_choice":
			relaxChoice[site.layer] = true
		case site.list == "function_call":
			relaxFunctionCall[site.layer] = true
		case site.list == "tool_config":
			// handled through deniedNames below
		case site.member >= 0:
			dropMember[memberKey{ek, site.key, site.member}] = true
		case site.key != "":
			dropKey[memberKey{ek, site.key, -1}] = true
		default:
			dropEntry[ek] = true
		}
	}
	out := shallow(body)
	layers := []map[string]any{out}
	if eb := mapField(body, "extra_body"); eb != nil {
		eb = shallow(eb)
		out["extra_body"] = eb
		layers = append(layers, eb)
	}
	remaining := map[string]bool{}
	anyLeft := false
	for li, layer := range layers {
		for _, key := range toolListKeys {
			list, ok := layer[key].([]any)
			if !ok {
				if _, present := layer[key]; present && dropEntry[entryKey{li, key, -1}] {
					delete(layer, key)
				}
				continue
			}
			kept := make([]any, 0, len(list))
			for i, entry := range list {
				ek := entryKey{li, key, i}
				if dropEntry[ek] {
					continue
				}
				m, isMap := entry.(map[string]any)
				if !isMap {
					kept = append(kept, entry)
					continue
				}
				affected := false
				for mk := range dropMember {
					affected = affected || mk.entryKey == ek
				}
				for mk := range dropKey {
					affected = affected || mk.entryKey == ek
				}
				nm := m
				if affected {
					nm = shallow(m)
					members := 0
					for _, mk := range [...]string{"tools", declarationKeys[0], declarationKeys[1]} {
						ml, isList := m[mk].([]any)
						if !isList || mk == "tools" && strField(m, "type") != "namespace" {
							continue
						}
						lookup := mk
						if mk == "tools" {
							lookup = ""
						}
						km := make([]any, 0, len(ml))
						for mi, member := range ml {
							if !dropMember[memberKey{ek, lookup, mi}] {
								km = append(km, member)
							}
						}
						members += len(km)
						if len(km) == 0 {
							delete(nm, mk)
						} else {
							nm[mk] = km
						}
					}
					for k := range m {
						if dropKey[memberKey{ek, k, -1}] {
							delete(nm, k)
						}
					}
					// An entry that only held members / keyed tools and has none left is dropped.
					rest := 0
					for k := range nm {
						if k != "type" && k != "name" && k != "description" {
							rest++
						}
					}
					if rest == 0 || strField(nm, "type") == "namespace" && members == 0 {
						continue
					}
				}
				kept = append(kept, nm)
				for _, n := range entryNames(nm) {
					remaining[n] = true
				}
				for _, dk := range declarationKeys {
					for _, decl := range listField(nm, dk) {
						if dm, ok := decl.(map[string]any); ok {
							remaining[strField(dm, "name")] = true
						}
					}
				}
			}
			if len(kept) == 0 {
				delete(layer, key)
			} else {
				layer[key] = kept
				anyLeft = true
			}
		}
	}
	for li, layer := range layers {
		if tc, present := layer["tool_choice"]; present {
			named := ""
			switch t := tc.(type) {
			case string:
				if !plainChoices[t] {
					named = t
				}
			case map[string]any:
				if ns := entryNames(t); len(ns) > 0 {
					named = ns[0]
				} else if nested := mapField(t, strField(t, "type")); nested != nil {
					named = strField(nested, "name")
				}
			}
			switch {
			case !anyLeft:
				delete(layer, "tool_choice") // nothing left to choose from; most upstreams refuse a choice without tools
				delete(layer, "parallel_tool_calls")
			case relaxChoice[li] || named != "" && (deniedNames[named] || !remaining[named]):
				if _, isMap := tc.(map[string]any); isMap && isAnthropicChoice(tc) {
					layer["tool_choice"] = map[string]any{"type": "none"}
				} else {
					layer["tool_choice"] = "none"
				}
			}
		}
		if fc, present := layer["function_call"]; present {
			named := ""
			switch t := fc.(type) {
			case string:
				if t != "auto" && t != "none" {
					named = t
				}
			case map[string]any:
				named = strField(t, "name")
			}
			if _, has := layer["functions"]; !has {
				delete(layer, "function_call")
			} else if relaxFunctionCall[li] || named != "" && (deniedNames[named] || !remaining[named]) {
				layer["function_call"] = "none"
			}
		}
		for _, ck := range [...]string{"toolConfig", "tool_config"} {
			cfg := mapField(layer, ck)
			if cfg == nil {
				continue
			}
			for _, fk := range [...]string{"functionCallingConfig", "function_calling_config"} {
				fcc := mapField(cfg, fk)
				if fcc == nil {
					continue
				}
				nfcc := shallow(fcc)
				listed, keptNames := false, 0
				for _, nk := range [...]string{"allowedFunctionNames", "allowed_function_names"} {
					names, ok := fcc[nk].([]any)
					if !ok {
						continue
					}
					listed = true
					kn := make([]any, 0, len(names))
					for _, n := range names {
						if s, _ := n.(string); s != "" && !deniedNames[s] && remaining[s] {
							kn = append(kn, n)
						}
					}
					keptNames += len(kn)
					if len(kn) == 0 {
						delete(nfcc, nk)
					} else {
						nfcc[nk] = kn
					}
				}
				mode := strings.ToUpper(strField(fcc, "mode"))
				if listed && keptNames == 0 || !anyLeft && (mode == "ANY" || mode == "VALIDATED") {
					nfcc["mode"] = "NONE"
				}
				ncfg := shallow(cfg)
				ncfg[fk] = nfcc
				layer[ck] = ncfg
				cfg = ncfg
			}
		}
	}
	return out, removed
}

func isAnthropicChoice(tc any) bool {
	m, _ := tc.(map[string]any)
	switch strField(m, "type") {
	case "tool", "any", "auto", "none":
		_, hasFn := m["function"]
		return !hasFn
	}
	return false
}

func shallow(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}
