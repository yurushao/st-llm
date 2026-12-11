package rulelang

import (
	"fmt"
	"net/netip"
	"regexp"
	"strings"
)

// LiteLLM's primitives (litellm/proxy/guardrails/guardrail_hooks/custom_code/primitives.py).

type reCacheEntry struct {
	re  *compiledRe
	err *reError
}

// regexFor returns the compiled pattern of a regex primitive call. fallback reports a pattern that
// Python's re rejects: the primitive then returns its LiteLLM fallback value.
func (m *machine) regexFor(x *callExpr, pat, flags Value) (re *compiledRe, fallback bool, err error) {
	if x.re != nil {
		return x.re, false, m.checkTime()
	}
	spec := x.bi.re
	ps, ok := pat.(string)
	if !ok {
		return nil, false, rtErr(x.name + "(): first argument must be string or compiled pattern")
	}
	f := int64(0)
	if !isMissing(flags) {
		n, ok := asIndex(flags)
		if !ok {
			return nil, false, rtErr(x.name + "(): flags must be an integer, not " + typeName(flags))
		}
		f = n
	}
	if msg := checkReFlags(f); msg != "" {
		return nil, false, rtErr(x.name + "(): " + msg)
	}
	if err := m.checkTime(); err != nil {
		return nil, false, err
	}
	if len(ps) > m.lim.MaxRegexSize {
		return nil, false, rtErr(fmt.Sprintf("%s(): regular expression is %d bytes long, limit is %d", x.name, len(ps), m.lim.MaxRegexSize))
	}
	key := reKey{pat: ps, flags: f, mode: spec.mode}
	re, ok = m.p.prewarm[key]
	if !ok {
		ent, cached := m.reCache[key]
		if !cached {
			m.steps += 64 + 4*len(ps)
			if m.steps >= m.nextCheck {
				if err := m.slowTick(); err != nil {
					return nil, false, err
				}
			}
			if err := m.alloc(256 + 16*len(ps)); err != nil {
				return nil, false, err
			}
			ent.re, ent.err = compileRegex(ps, f, spec.mode, m.lim)
			if len(m.reCache) < maxRegexCache {
				if m.reCache == nil {
					m.reCache = map[reKey]reCacheEntry{}
				}
				m.reCache[key] = ent
			}
		}
		if ent.err != nil {
			if ent.err.invalid {
				return nil, true, nil
			}
			return nil, false, rtErr(x.name + "(): " + ent.err.msg)
		}
		re = ent.re
	}
	if spec.noEmpty && re.nullable {
		return nil, false, rtErr(x.name + "(): " + errEmptyMatch)
	}
	return re, false, nil
}

// reWork charges a regex scan of n bytes: one step per 256 bytes, times cost (RE2 runs in time
// proportional to text length times program size in the worst case).
func (m *machine) reWork(n, cost int) error {
	m.steps += 1 + (n>>8)*cost
	if m.steps >= m.nextCheck {
		return m.slowTick()
	}
	return nil
}

func reText(name string, v Value) (string, error) {
	s, ok := v.(string)
	if !ok {
		return "", rtErr(name + "(): expected string or bytes-like object, got '" + typeName(v) + "'")
	}
	return s, nil
}

// dollarAmbiguous handles the one case where the translation of a non-multiline `$` is not exact for
// successive matches: the text ends with a newline, before which Python's `$` also matches. It runs the
// pattern under both readings; when they find the same matches the result is exact, otherwise the call
// is refused.
func (m *machine) dollarAmbiguous(name string, re *compiledRe, text string) error {
	if re.alt == nil || !strings.HasSuffix(text, "\n") {
		return nil
	}
	if err := m.reWork(2*len(text), re.cost); err != nil {
		return err
	}
	const per = 40
	limit := (m.lim.MaxAlloc-m.used)/(2*per) + 1
	a := re.re.FindAllStringIndex(text, limit)
	b := re.alt.FindAllStringIndex(text, limit)
	if len(a) >= limit || len(b) >= limit {
		return ErrMemoryLimit
	}
	same := len(a) == len(b)
	for i := 0; same && i < len(a); i++ {
		same = a[i][0] == b[i][0] && a[i][1] == b[i][1]
	}
	if !same {
		return rtErr(name + "(): '$' matched before the newline that ends the text; Python and RE2 differ here (use \\Z for the very end, or (?m) for line ends)")
	}
	return nil
}

func (m *machine) findAll(name string, re *compiledRe, text string) (Value, error) {
	if err := m.reWork(len(text), re.cost); err != nil {
		return nil, err
	}
	if err := m.dollarAmbiguous(name, re, text); err != nil {
		return nil, err
	}
	ng := re.re.NumSubexp()
	per := szElem + 24
	if ng > 1 {
		per += szList + ng*szElem
	}
	limit := (m.lim.MaxAlloc-m.used)/per + 1
	locs := re.re.FindAllStringSubmatchIndex(text, limit)
	if len(locs) >= limit {
		return nil, ErrMemoryLimit
	}
	if err := m.alloc(szList + len(locs)*per); err != nil {
		return nil, err
	}
	group := func(loc []int, g int) Value {
		if loc[2*g] < 0 {
			return ""
		}
		return text[loc[2*g]:loc[2*g+1]]
	}
	items := make([]Value, len(locs))
	for i, loc := range locs {
		switch ng {
		case 0:
			items[i] = group(loc, 0)
		case 1:
			items[i] = group(loc, 1)
		default:
			t := make([]Value, ng)
			for g := 1; g <= ng; g++ {
				t[g-1] = group(loc, g)
			}
			items[i] = &Tuple{items: t}
		}
	}
	return &List{items: items}, nil
}

// goTemplate renders a parsed Python template in regexp.Expand syntax.
func goTemplate(parts []tplPart) (tpl string, literal bool, litLen, refs int) {
	literal = true
	var b strings.Builder
	for _, p := range parts {
		if p.group < 0 {
			b.WriteString(strings.ReplaceAll(p.lit, "$", "$$"))
			litLen += len(p.lit)
			continue
		}
		literal = false
		refs++
		b.WriteString("${" + itoa(p.group) + "}")
	}
	return b.String(), literal, litLen, refs
}

func (m *machine) regexReplace(name string, re *compiledRe, parts []tplPart, text string) (Value, error) {
	if err := m.reWork(len(text), re.cost); err != nil {
		return nil, err
	}
	if err := m.dollarAmbiguous(name, re, text); err != nil {
		return nil, err
	}
	tpl, literal, litLen, refs := goTemplate(parts)
	budget := m.lim.MaxAlloc - m.used
	// Upper bound of the output without looking at the text: every match is at least minLen bytes.
	bound := int64(len(text)) + int64(len(text)/re.minLen)*int64(litLen) + int64(refs)*int64(len(text))
	if bound > int64(budget) {
		// Count the matches to get a tighter bound before building the output.
		n, matched := 0, 0
		_ = re.re.ReplaceAllStringFunc(text, func(s string) string {
			n++
			matched += len(s)
			return ""
		})
		if err := m.reWork(len(text), re.cost); err != nil {
			return nil, err
		}
		bound = int64(len(text)-matched) + int64(n)*int64(litLen) + int64(refs)*int64(matched)
		if bound > int64(budget) {
			return nil, ErrMemoryLimit
		}
	}
	var out string
	if literal {
		lit := ""
		if len(parts) > 0 {
			lit = parts[0].lit
			for _, p := range parts[1:] {
				lit += p.lit
			}
		}
		out = re.re.ReplaceAllLiteralString(text, lit)
	} else {
		out = re.re.ReplaceAllString(text, tpl)
	}
	if err := m.alloc(szStr + len(out)); err != nil {
		return nil, err
	}
	return out, nil
}

// Code detection tables, verbatim from primitives.py (_CODE_PATTERNS, matched with IGNORECASE|MULTILINE).
var codePatterns = []struct {
	lang     string
	patterns []string
}{
	{"sql", []string{
		`\b(SELECT|INSERT|UPDATE|DELETE|DROP|CREATE|ALTER|TRUNCATE)\b.*\b(FROM|INTO|TABLE|SET|WHERE)\b`,
		`\b(SELECT)\s+[\w\*,\s]+\s+FROM\s+\w+`,
		`\b(INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)\b`,
	}},
	{"python", []string{
		`^\s*(def|class|import|from|if|for|while|try|except|with)\s+`,
		`^\s*@\w+`,
		`\b(print|len|range|str|int|float|list|dict|set)\s*\(`,
	}},
	{"javascript", []string{
		`\b(function|const|let|var|class|import|export)\s+`,
		`=>`,
		`\b(console\.(log|error|warn))\s*\(`,
	}},
	{"typescript", []string{
		`:\s*(string|number|boolean|any|void|never)\b`,
		`\b(interface|type|enum)\s+\w+`,
		`<[A-Z]\w*>`,
	}},
	{"java", []string{
		`\b(public|private|protected)\s+(static\s+)?(class|void|int|String)\b`,
		`\bSystem\.(out|err)\.print`,
	}},
	{"go", []string{
		`\bfunc\s+\w+\s*\(`,
		`\b(package|import)\s+`,
		`:=`,
	}},
	{"rust", []string{
		`\b(fn|let|mut|impl|struct|enum|pub|mod)\s+`,
		`->`,
		`\b(println!|format!)\s*\(`,
	}},
	{"shell", []string{
		`^#!.*\b(bash|sh|zsh)\b`,
		`\b(echo|grep|sed|awk|cat|ls|cd|mkdir|rm)\s+`,
		`\$\{?\w+\}?`,
	}},
	{"html", []string{
		`<\s*(html|head|body|div|span|p|a|img|script|style)\b[^>]*>`,
		`</\s*(html|head|body|div|span|p|a|script|style)\s*>`,
	}},
	{"css", []string{
		`\{[^}]*:\s*[^}]+;[^}]*\}`,
		`@(media|keyframes|import|font-face)\b`,
	}},
}

type codeLang struct {
	lang string
	res  []*regexp.Regexp
}

var (
	codeLangs []codeLang
	urlRe     *compiledRe
)

func mustRegex(pat string, flags int64, mode reMode) *compiledRe {
	lim := DefaultLimits()
	re, err := compileRegex(pat, flags, mode, lim)
	if err != nil {
		panic("rulelang: built-in pattern does not compile: " + pat + ": " + err.msg)
	}
	return re
}

func init() {
	for _, cp := range codePatterns {
		cl := codeLang{lang: cp.lang}
		for _, p := range cp.patterns {
			cl.res = append(cl.res, mustRegex(p, reI|reM, reSearch).re)
		}
		codeLangs = append(codeLangs, cl)
	}
	// _URL_PATTERN
	urlRe = mustRegex(`https?://(?:[-\w.]|(?:%[\da-fA-F]{2}))+[^\s]*`, reI, reIter)
}

func (m *machine) detectLanguages(name string, v Value) ([]Value, error) {
	text, err := reText(name, v)
	if err != nil {
		return nil, err
	}
	if err := m.alloc(szList + len(codeLangs)*szElem); err != nil {
		return nil, err
	}
	out := []Value{}
	for _, cl := range codeLangs {
		for _, re := range cl.res {
			if err := m.checkTime(); err != nil {
				return nil, err
			}
			if err := m.reWork(len(text), 1); err != nil {
				return nil, err
			}
			if re.MatchString(text) {
				out = append(out, cl.lang)
				break
			}
		}
	}
	return out, nil
}

// urlSplit mirrors the parts of urllib.parse.urlsplit that is_valid_url / get_url_domain depend on:
// scheme, netloc and whether urlsplit raises ValueError.
func urlSplit(url string) (scheme, netloc string, ok bool) {
	url = strings.TrimLeftFunc(url, func(r rune) bool { return r <= ' ' })
	if strings.ContainsAny(url, "\t\r\n") {
		url = strings.NewReplacer("\t", "", "\r", "", "\n", "").Replace(url)
	}
	if i := strings.IndexByte(url, ':'); i > 0 && (url[0] >= 'a' && url[0] <= 'z' || url[0] >= 'A' && url[0] <= 'Z') {
		valid := true
		for k := 0; k < i; k++ {
			c := url[k]
			if !(isIdentChar(c) && c != '_' || c == '+' || c == '-' || c == '.') {
				valid = false
				break
			}
		}
		if valid {
			scheme, url = strings.ToLower(url[:i]), url[i+1:]
		}
	}
	if strings.HasPrefix(url, "//") {
		end := len(url)
		if k := strings.IndexAny(url[2:], "/?#"); k >= 0 {
			end = 2 + k
		}
		netloc = url[2:end]
		open, shut := strings.Contains(netloc, "["), strings.Contains(netloc, "]")
		if open != shut {
			return "", "", false
		}
		if open && !bracketedNetlocOK(netloc) {
			return "", "", false
		}
	}
	if !isASCII(netloc) {
		for _, r := range netloc {
			if pyNetlocUnsafe[r] {
				return "", "", false
			}
		}
	}
	return scheme, netloc, true
}

// bracketedNetlocOK mirrors urllib.parse._check_bracketed_netloc.
func bracketedNetlocOK(netloc string) bool {
	hp := netloc
	if i := strings.LastIndexByte(netloc, '@'); i >= 0 {
		hp = netloc[i+1:]
	}
	var host string
	if i := strings.IndexByte(hp, '['); i >= 0 {
		if i > 0 {
			return false
		}
		bracketed := hp[1:]
		port := ""
		host = bracketed
		if j := strings.IndexByte(bracketed, ']'); j >= 0 {
			host, port = bracketed[:j], bracketed[j+1:]
		}
		if port != "" && !strings.HasPrefix(port, ":") {
			return false
		}
	} else {
		host = hp
		if j := strings.IndexByte(hp, ':'); j >= 0 {
			host = hp[:j]
		}
	}
	if strings.HasPrefix(host, "v") {
		// \Av[a-fA-F0-9]+\..+\z
		k := 1
		for k < len(host) && hexVal(host[k]) >= 0 {
			k++
		}
		return k > 1 && k < len(host) && host[k] == '.' && k+1 < len(host) && !strings.Contains(host[k+1:], "\n")
	}
	if !isASCII(host) {
		return false
	}
	addr, err := netip.ParseAddr(host)
	return err == nil && addr.Is6()
}

func boolArg(v Value) bool { return !isMissing(v) && truthy(v) }

func init() {
	// ---- results ----
	def("allow", sig(), func(m *machine, _ *callExpr, a []Value) (Value, error) {
		if err := m.alloc(szDict + szEntry); err != nil {
			return nil, err
		}
		d := newDict(1)
		d.put("action", "allow")
		return d, nil
	})
	def("block", sig("reason", "detection_info?"), func(m *machine, _ *callExpr, a []Value) (Value, error) {
		if err := m.alloc(szDict + 3*szEntry); err != nil {
			return nil, err
		}
		d := newDict(3)
		d.put("action", "block")
		d.put("reason", a[0])
		if boolArg(a[1]) {
			d.put("detection_info", a[1])
		}
		return d, nil
	})
	def("flag", sig("reason", "metadata?"), func(m *machine, _ *callExpr, a []Value) (Value, error) {
		if err := m.alloc(2*szDict + 3*szEntry); err != nil {
			return nil, err
		}
		d := newDict(3)
		d.put("action", "flag")
		d.put("reason", a[0])
		if isMissing(a[1]) || a[1] == nil {
			d.put("metadata", newDict(0))
		} else {
			d.put("metadata", a[1])
		}
		return d, nil
	})
	def("modify", sig("texts?", "images?", "tool_calls?"), func(m *machine, _ *callExpr, a []Value) (Value, error) {
		if err := m.alloc(szDict + 2*szEntry); err != nil {
			return nil, err
		}
		for i, k := range [...]string{"images", "tool_calls"} {
			if v := a[i+1]; !isMissing(v) && v != nil {
				return nil, rtErr("modify(" + k + "=...) is not supported: stllm custom code can only modify texts")
			}
		}
		d := newDict(2)
		d.put("action", "modify")
		if !isMissing(a[0]) && a[0] != nil {
			d.put("texts", a[0])
		}
		return d, nil
	})

	// ---- regex ----
	def("regex_match", sig("text", "pattern", "flags?"), func(m *machine, x *callExpr, a []Value) (Value, error) {
		re, fallback, err := m.regexFor(x, a[1], a[2])
		if err != nil || fallback {
			return false, err
		}
		text, err := reText(x.name, a[0])
		if err != nil {
			return nil, err
		}
		if err := m.reWork(len(text), re.cost); err != nil {
			return nil, err
		}
		return re.re.MatchString(text), nil
	}).re = &reSpec{pattern: 1, flags: 2, repl: -1, mode: reSearch}
	def("regex_match_all", sig("text", "pattern", "flags?"), func(m *machine, x *callExpr, a []Value) (Value, error) {
		re, fallback, err := m.regexFor(x, a[1], a[2])
		if err != nil || fallback {
			return false, err
		}
		text, err := reText(x.name, a[0])
		if err != nil {
			return nil, err
		}
		if err := m.reWork(len(text), re.cost); err != nil {
			return nil, err
		}
		return re.re.MatchString(text), nil
	}).re = &reSpec{pattern: 1, flags: 2, repl: -1, mode: reFull}
	def("regex_replace", sig("text", "pattern", "replacement", "flags?"), func(m *machine, x *callExpr, a []Value) (Value, error) {
		re, fallback, err := m.regexFor(x, a[1], a[3])
		if err != nil {
			return nil, err
		}
		if fallback {
			return a[0], nil
		}
		repl, ok := a[2].(string)
		if !ok {
			return nil, rtErr(x.name + "(): replacement must be a string, not " + typeName(a[2]))
		}
		text, err := reText(x.name, a[0])
		if err != nil {
			return nil, err
		}
		parts := x.tpl
		if !x.isTpl {
			var msg string
			if err := m.work(len(repl)); err != nil {
				return nil, err
			}
			if err := m.alloc(2 * len(repl)); err != nil {
				return nil, err
			}
			if parts, msg = parseTemplate(repl, re); msg != "" {
				if strings.HasPrefix(msg, errUnknownGroup) {
					return nil, rtErr(x.name + "(): invalid replacement: " + msg) // IndexError in Python
				}
				return text, nil // re.error: LiteLLM returns the text unchanged
			}
		}
		return m.regexReplace(x.name, re, parts, text)
	}).re = &reSpec{pattern: 1, flags: 3, repl: 2, mode: reIter, noEmpty: true}
	def("regex_find_all", sig("text", "pattern", "flags?"), func(m *machine, x *callExpr, a []Value) (Value, error) {
		re, fallback, err := m.regexFor(x, a[1], a[2])
		if err != nil {
			return nil, err
		}
		if fallback {
			if err := m.alloc(szList); err != nil {
				return nil, err
			}
			return &List{}, nil
		}
		text, err := reText(x.name, a[0])
		if err != nil {
			return nil, err
		}
		return m.findAll(x.name, re, text)
	}).re = &reSpec{pattern: 1, flags: 2, repl: -1, mode: reIter, noEmpty: true}

	// ---- JSON ----
	def("json_parse", sig("text"), func(m *machine, _ *callExpr, a []Value) (Value, error) {
		s, ok := a[0].(string)
		if !ok {
			return nil, nil // json.loads raises TypeError, which json_parse turns into None
		}
		return m.jsonParse(s)
	})
	def("json_stringify", sig("obj"), func(m *machine, _ *callExpr, a []Value) (Value, error) { return m.jsonStringify(a[0]) })
	def("json_schema_valid", sig("obj", "schema"), func(m *machine, _ *callExpr, a []Value) (Value, error) {
		return m.jsonSchemaValid(a[0], a[1])
	})

	// ---- URLs ----
	def("extract_urls", sig("text"), func(m *machine, x *callExpr, a []Value) (Value, error) {
		text, err := reText(x.name, a[0])
		if err != nil {
			return nil, err
		}
		if err := m.checkTime(); err != nil {
			return nil, err
		}
		return m.findAll(x.name, urlRe, text)
	})
	def("is_valid_url", sig("url"), func(m *machine, _ *callExpr, a []Value) (Value, error) {
		s, ok := a[0].(string)
		if !ok {
			return false, nil
		}
		if err := m.work(len(s)); err != nil {
			return nil, err
		}
		scheme, netloc, ok := urlSplit(s)
		return ok && scheme != "" && netloc != "", nil
	})
	def("all_urls_valid", sig("text"), func(m *machine, x *callExpr, a []Value) (Value, error) {
		text, err := reText(x.name, a[0])
		if err != nil {
			return nil, err
		}
		if err := m.checkTime(); err != nil {
			return nil, err
		}
		urls, err := m.findAll(x.name, urlRe, text)
		if err != nil {
			return nil, err
		}
		for _, u := range urls.(*List).items {
			if err := m.tick(); err != nil {
				return nil, err
			}
			scheme, netloc, ok := urlSplit(u.(string))
			if !ok || scheme == "" || netloc == "" {
				return false, nil
			}
		}
		return true, nil
	})
	def("get_url_domain", sig("url"), func(m *machine, _ *callExpr, a []Value) (Value, error) {
		s, ok := a[0].(string)
		if !ok {
			return nil, nil
		}
		if err := m.work(len(s)); err != nil {
			return nil, err
		}
		_, netloc, ok := urlSplit(s)
		if !ok || netloc == "" {
			return nil, nil
		}
		return netloc, nil
	})
	for _, n := range []string{"http_request", "http_get", "http_post"} {
		def(n, sig(), nil).unsupported = "stllm custom code has no network access (" + n + " is not available)"
	}

	// ---- code detection ----
	def("detect_code", sig("text"), func(m *machine, x *callExpr, a []Value) (Value, error) {
		langs, err := m.detectLanguages(x.name, a[0])
		return len(langs) > 0, err
	})
	def("detect_code_languages", sig("text"), func(m *machine, x *callExpr, a []Value) (Value, error) {
		langs, err := m.detectLanguages(x.name, a[0])
		if err != nil {
			return nil, err
		}
		return &List{items: langs}, nil
	})
	def("contains_code_language", sig("text", "languages"), func(m *machine, x *callExpr, a []Value) (Value, error) {
		langs, err := m.detectLanguages(x.name, a[0])
		if err != nil {
			return nil, err
		}
		found := false
		err = m.iterate(a[1], func(v Value) (bool, error) {
			s, ok := v.(string)
			if !ok {
				return true, rtErr(x.name + "(): languages must be strings, got " + typeName(v))
			}
			ls, err := m.lower(s)
			if err != nil {
				return true, err
			}
			for _, d := range langs {
				if d == ls {
					found = true
					return true, nil
				}
			}
			return false, nil
		})
		return found, err
	})

	// ---- text ----
	def("contains", sig("text", "substring"), func(m *machine, _ *callExpr, a []Value) (Value, error) {
		return m.contains(a[0], a[1])
	})
	def("contains_any", sig("text", "substrings"), func(m *machine, _ *callExpr, a []Value) (Value, error) {
		found := false
		err := m.iterate(a[1], func(v Value) (bool, error) {
			var err error
			found, err = m.contains(a[0], v)
			return found, err
		})
		return found, err
	})
	def("contains_all", sig("text", "substrings"), func(m *machine, _ *callExpr, a []Value) (Value, error) {
		all := true
		err := m.iterate(a[1], func(v Value) (bool, error) {
			var err error
			all, err = m.contains(a[0], v)
			return !all, err
		})
		if err != nil {
			return nil, err
		}
		return all, nil
	})
	strArg := func(name string, v Value) (string, error) {
		s, ok := v.(string)
		if !ok {
			return "", rtErr(name + "(): expected str, got " + typeName(v))
		}
		return s, nil
	}
	def("word_count", sig("text"), func(m *machine, x *callExpr, a []Value) (Value, error) {
		s, err := strArg(x.name, a[0])
		if err != nil {
			return nil, err
		}
		if err := m.work(len(s)); err != nil {
			return nil, err
		}
		return int64(countFields(s)), nil
	})
	def("char_count", sig("text"), func(m *machine, _ *callExpr, a []Value) (Value, error) {
		n, err := m.length(a[0])
		return n, err
	})
	def("lower", sig("text"), func(m *machine, x *callExpr, a []Value) (Value, error) {
		s, err := strArg(x.name, a[0])
		if err != nil {
			return nil, err
		}
		return m.lower(s)
	})
	def("upper", sig("text"), func(m *machine, x *callExpr, a []Value) (Value, error) {
		s, err := strArg(x.name, a[0])
		if err != nil {
			return nil, err
		}
		return m.upper(s)
	})
	def("trim", sig("text"), func(m *machine, x *callExpr, a []Value) (Value, error) {
		s, err := strArg(x.name, a[0])
		if err != nil {
			return nil, err
		}
		if err := m.work(len(s)); err != nil {
			return nil, err
		}
		return pyStrip(s, true, true), nil
	})
}
