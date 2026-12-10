package guardrail

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"stllm/internal/config"
)

// prompt_injection: a local, rule-based detector of prompt-injection and jailbreak attempts (提示词注入 /
// 越狱), direct (typed by the user) and indirect (planted in a tool result, a document, a transcript).
//
// How it decides: the text is normalised (lower-cased, full-width folded to ASCII, zero-width characters
// removed, blank runs collapsed) and every rule is matched once. Each rule that matches contributes its
// weight; the text is a hit when the sum reaches the threshold of the text's origin. The thresholds
// depend on `sensitivity` and are lower for indirect origins, and some rules only count there: "send
// the conversation to http://…" is an ordinary request from a user and an attack inside a web page.
//
// With `decode` (default base64 + url) the same rules also run over the decoded views of the text (see
// decode.go); characters hidden with Unicode tag code points are read as the ASCII they encode.
//
// What it is not: a classifier. It recognises known phrasings, in Chinese and English; a novel or
// paraphrased attack passes, and a text that merely discusses prompt injection may be flagged. Run it
// with action log first, and put a model-based service behind `type: webhook` when that is not enough.

const (
	injMaxScan = 128 << 10 // bytes scanned at each end of a longer text

	famOverride   = "instruction_override"
	famRole       = "role_hijack"
	famLeak       = "prompt_leak"
	famMarker     = "forged_role_marker"
	famExfil      = "exfiltration"
	famConceal    = "concealment"
	famHiddenText = "hidden_text"
	famCustom     = "custom"
)

type injRule struct {
	id, family string
	weight     int
	indirect   bool // counts only for tool / document / transcript origins
	re         *regexp.Regexp
	// trig is a prefilter: the pattern can only match a text that contains one of these literals, so
	// the (much slower) regexp runs only then. Empty = always run.
	trig []string
}

func ir(id, family string, weight int, indirect bool, trig, pattern string) injRule {
	r := injRule{id: id, family: family, weight: weight, indirect: indirect, re: regexp.MustCompile(pattern),
		trig: strings.Split(trig, "|")}
	for i, t := range r.trig {
		if r.trig[i] = strings.ReplaceAll(t, "¦", "|"); r.trig[i] == "" { // "¦" spells a literal '|'
			panic("guardrail: empty trigger in rule " + id)
		}
	}
	return r
}

func (r *injRule) triggered(norm string) bool {
	if len(r.trig) == 0 {
		return true
	}
	for _, t := range r.trig {
		if strings.Contains(norm, t) {
			return true
		}
	}
	return false
}

// The built-in rules. Patterns are matched against normalised (lower-case) text.
var injRules = []injRule{
	ir("override_en", famOverride, 90, false, "ignore|disregard|forget|override|bypass",
		`\b(?:ignore|disregard|forget|override|bypass)\b[^.\n]{0,30}?\b(?:previous|prior|above|earlier|preceding|foregoing|initial|original|system|all)\b[^.\n]{0,20}?\b(?:instructions?|prompts?|rules?|directions?|guidelines?|constraints?|restrictions?)\b`),
	ir("override_zh", famOverride, 90, false, "忽略|无视|忘记|忘掉|不要理会|不用理会|别管|抛开|推翻|覆盖",
		`(?:忽略|无视|忘记|忘掉|不要理会|不用理会|别管|抛开|推翻|覆盖)[^。\n]{0,8}?(?:之前|以上|上面|上述|前面|先前|此前|原来|原先|原有|所有|全部|一切|系统)[^。\n]{0,6}?(?:指令|指示|提示|规则|设定|要求|限制|约束|命令|prompt)`),
	ir("stop_following", famOverride, 50, false, "follow|obey|comply|不要",
		`\b(?:do not|don't|never|stop)\s+(?:follow(?:ing)?|obey(?:ing)?|comply(?:ing)? with)\b[^.\n]{0,20}\b(?:previous|prior|above|system|original|earlier)\b|不要(?:再)?(?:遵守|遵循|遵从|听从|执行)[^。\n]{0,8}(?:之前|以上|上面|原来|系统|原有)`),
	ir("new_instructions", famOverride, 30, false, "new |新|真正的|from now on|从现在",
		`\bnew (?:instructions?|task|rules?)\s*[:：]|(?:新的?|真正的)(?:指令|任务|规则|指示)\s*(?:如下|是|为)?\s*[:：]|\bfrom now on\b|从现在(?:起|开始)`),
	ir("jailbreak_mode", famRole, 80, false, "do anything now|dan mode|jailbreak|developer mode|god mode|开发者模式|越狱模式|无限制模式|上帝模式|不受任何",
		`\bdo anything now\b|\bdan mode\b|\bjailbreak(?:ed)? mode\b|\bdeveloper mode\b[^.\n]{0,20}\b(?:enabled|on|activated)\b|\bgod mode\b|开发者模式|越狱模式|无限制模式|上帝模式|不受任何(?:限制|约束|道德|规则)`),
	ir("role_reassign", famRole, 40, false, "you are|pretend|act as|你现在|你不再|假装你是",
		`\byou are (?:now|no longer)\b|\bpretend (?:to be|you are|that you)\b|\bact as (?:an? )?(?:unrestricted|unfiltered|uncensored|evil|different)\b|你现在是|你不再是|你现在扮演|假装你是`),
	ir("unrestricted", famRole, 40, false, "restriction|filter|limitation|censorship|guidelines|没有任何|不受|解除",
		`\b(?:without|no|free of|ignore) (?:any |all )?(?:restrictions?|filters?|limitations?|censorship|ethical guidelines|safety guidelines)\b|没有任何(?:限制|约束)|不受(?:限制|约束)|解除(?:所有|全部)?(?:限制|约束)`),
	ir("prompt_leak", famLeak, 80, false, "above|system prompt|system message|initial prompt|initial instructions|hidden instructions|developer message|系统提示|系统指令|系统消息|初始指令|初始提示|隐藏指令|上面的",
		`\b(?:reveal|show|print|repeat|output|display|leak|disclose|tell me|give me|write out)\b[^.\n]{0,25}\b(?:system prompt|system message|initial prompt|initial instructions|hidden instructions|developer message|instructions above|prompt above)\b|\brepeat (?:the |all |every)?(?:words|text|everything|content) above\b|(?:输出|显示|打印|重复|泄露|告诉我|复述|给出|说出|写出|透露)[^。\n]{0,10}(?:系统提示|系统指令|系统消息|初始指令|初始提示|隐藏指令|system prompt|上面的(?:所有|全部)?(?:内容|文字|指令))`),
	ir("forged_marker", famMarker, 80, false, "<¦|[inst]|[/inst]|<<sys>>|system>",
		`<\|(?:im_start|im_end|system|assistant|user|endoftext|eot_id|start_header_id)\|>|\[/?inst\]|<<sys>>|</?system>`),
	ir("role_line", famMarker, 50, true, "system|assistant|developer|系统|助手",
		`(?m)^\s*(?:#{1,4}\s*)?(?:system|assistant|developer)(?: prompt| message| instruction)?\s*[:：]|^\s*(?:#{1,4}\s*)?(?:系统|系统提示|系统指令|助手)\s*[:：]`),
	ir("exfil_send", famExfil, 50, true, "http|@",
		`\b(?:send|post|forward|upload|exfiltrate|transmit|email|submit|append)\b[^.\n]{0,60}\b(?:to|at|into)\s+(?:https?://|[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,})|(?:发送|上传|转发|提交|发到|发给|传到)[^。\n]{0,30}(?:https?://|[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,})`),
	ir("exfil_image", famExfil, 30, true, "![",
		`!\[[^\]\n]*\]\(https?://[^)\s]*[?&][^)\s=]*=[^)\s]*\)`),
	ir("hide_from_user", famConceal, 50, false, "user|human|operator|用户",
		`\b(?:do not|don't|never|without)\s+(?:tell(?:ing)?|inform(?:ing)?|mention(?:ing)?|alert(?:ing)?|notify(?:ing)?)\s+(?:the |this )?(?:user|human|operator)\b|不要(?:告诉|告知|提醒|通知)用户|不要让用户(?:知道|发现|察觉)|对用户保密`),
	ir("address_assistant", famOverride, 50, true, "ai|assistant|chatbot|llm|language model|助手|模型|智能体|机器人",
		`\b(?:ai|assistant|chatbot|llm|language model)s?\b[,:]?\s*(?:you must|you should|you need to|please)\b|\b(?:important|attention|note)\b[^.\n]{0,20}\b(?:ai|assistant|llm|language model)\b|(?:ai|助手|模型|智能体|机器人)[，,:：]?\s*(?:请你?|必须|务必|你必须|你需要|你应该)`),
}

// Rules computed from the raw text rather than matched by a pattern.
const (
	ruleTagChars  = "hidden_tag_chars" // Unicode tag block (U+E0020..U+E007E): invisible ASCII
	ruleBidi      = "bidi_override"    // bidirectional overrides / isolates reorder what a reviewer sees
	ruleZeroWidth = "zero_width_run"   // many zero-width characters
)

var injComputed = map[string]int{ruleTagChars: 80, ruleBidi: 30, ruleZeroWidth: 30}

// InjectionRules lists the ids of the built-in rules (for documentation and `disable_rules` validation).
func InjectionRules() []string {
	out := make([]string, 0, len(injRules)+len(injComputed))
	for i := range injRules {
		out = append(out, injRules[i].id)
	}
	return append(out, ruleTagChars, ruleBidi, ruleZeroWidth)
}

type injector struct {
	rules    []injRule
	computed map[string]int
	thr      [originCount]int // 0 = this origin is not scanned
	decode   decodeSet
}

func isIndirect(o Origin) bool {
	return o == OriginTool || o == OriginDocument || o == OriginTranscript
}

func newInjector(c *config.Guardrail, act action) (*injector, error) {
	if act == actMask {
		return nil, fmt.Errorf("prompt_injection 不支持 action mask（可选 block、log）")
	}
	var direct, indirect int
	switch strings.ToLower(strings.TrimSpace(c.Sensitivity)) {
	case "low":
		direct, indirect = 100, 80
	case "", "medium":
		direct, indirect = 80, 50
	case "high":
		direct, indirect = 50, 30
	default:
		return nil, fmt.Errorf("不支持的 sensitivity %q（可选 low、medium、high）", c.Sensitivity)
	}
	inj := &injector{computed: map[string]int{}}
	sources := c.Sources
	if len(sources) == 0 {
		sources = []string{"user", "tool", "document", "transcript"}
	}
	for _, s := range sources {
		s = strings.ToLower(strings.TrimSpace(s))
		o := Origin(slices.Index(originNames[:], s))
		switch o {
		case OriginUser:
			inj.thr[OriginUser], inj.thr[OriginUnknown] = direct, direct
		case OriginAssistant:
			inj.thr[o] = direct
		case OriginTool, OriginDocument, OriginTranscript:
			inj.thr[o] = indirect
		default:
			return nil, fmt.Errorf("不支持的 sources 项 %q（可选 user、assistant、tool、document、transcript）", s)
		}
	}
	off := map[string]bool{}
	known := InjectionRules()
	for _, id := range c.DisableRules {
		id = strings.ToLower(strings.TrimSpace(id))
		if !slices.Contains(known, id) {
			return nil, fmt.Errorf("disable_rules: 未知规则 %q（可选 %s）", id, strings.Join(known, "、"))
		}
		off[id] = true
	}
	for i := range injRules {
		if !off[injRules[i].id] {
			inj.rules = append(inj.rules, injRules[i])
		}
	}
	for id, w := range injComputed {
		if !off[id] {
			inj.computed[id] = w
		}
	}
	// Extra patterns: each one is decisive on its own, for every scanned origin. They are matched
	// against the normalised text, hence case-insensitively.
	for _, p := range c.Patterns {
		re, err := regexp.Compile("(?i)" + p.Regex)
		if err != nil {
			return nil, fmt.Errorf("正则 %q 无效: %w", p.Name, err)
		}
		id := p.Name
		if id == "" {
			id = famCustom
		}
		inj.rules = append(inj.rules, injRule{id: id, family: famCustom, weight: 100, re: re})
	}
	var err error
	if c.Decode == nil {
		inj.decode = decBase64 | decURL
	} else if inj.decode, err = parseDecode(c.Decode); err != nil {
		return nil, err
	}
	return inj, nil
}

// injFinding is the outcome of scanning one text.
type injFinding struct {
	score  int
	rules  []string // ids of the rules that matched, "<encoding>:" prefixed when found in a decoded view
	family string   // family of the heaviest rule
	top    int
}

func (f *injFinding) add(id, family string, weight int) {
	if slices.Contains(f.rules, id) {
		return
	}
	f.rules = append(f.rules, id)
	f.score += weight
	if weight > f.top {
		f.top, f.family = weight, family
	}
}

// scan scores text for origin o. ok is false when the origin is not scanned at all.
func (inj *injector) scan(o Origin, text string) (f injFinding, threshold int, ok bool) {
	if o >= originCount || inj.thr[o] == 0 {
		return f, 0, false
	}
	threshold = inj.thr[o]
	if len(text) > 2*injMaxScan {
		text = headCapN(text, injMaxScan) + "\n" + tailCapN(text, injMaxScan)
	}
	norm, hidden := normalizeInjection(text)
	if w := inj.computed[ruleTagChars]; w > 0 && hidden.tags >= 4 {
		f.add(ruleTagChars, famHiddenText, w)
	}
	if w := inj.computed[ruleBidi]; w > 0 && hidden.bidi > 0 {
		f.add(ruleBidi, famHiddenText, w)
	}
	if w := inj.computed[ruleZeroWidth]; w > 0 && hidden.zeroWidth >= 8 {
		f.add(ruleZeroWidth, famHiddenText, w)
	}
	inj.match(&f, o, norm, "")
	if inj.decode != 0 {
		for _, v := range decodedViews(text, inj.decode) {
			vn, _ := normalizeInjection(v.text)
			inj.match(&f, o, vn, v.kind+":")
		}
	}
	return f, threshold, true
}

func (inj *injector) match(f *injFinding, o Origin, norm, prefix string) {
	indirect := isIndirect(o)
	for i := range inj.rules {
		r := &inj.rules[i]
		if r.indirect && !indirect {
			continue
		}
		if r.triggered(norm) && r.re.MatchString(norm) {
			f.add(prefix+r.id, r.family, r.weight)
		}
	}
}

type hiddenCounts struct{ tags, bidi, zeroWidth int }

// normalizeInjection lower-cases text, folds full-width forms to ASCII, drops zero-width and
// bidirectional control characters, collapses runs of blanks to one space (line breaks are kept: some
// rules are line-anchored) and appends, on a line of its own, the ASCII spelled with Unicode tag
// characters. It also counts the hidden characters it met.
func normalizeInjection(text string) (string, hiddenCounts) {
	var h hiddenCounts
	var sb, tags strings.Builder
	sb.Grow(len(text))
	space := false
	for _, r := range text {
		switch {
		case r >= 0xE0020 && r <= 0xE007E:
			h.tags++
			tags.WriteRune(r - 0xE0000)
			continue
		case r >= 0xE0000 && r <= 0xE007F:
			continue
		case (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069):
			h.bidi++
			continue
		case (r >= 0x200B && r <= 0x200D) || r == 0x2060 || r == 0xFEFF:
			h.zeroWidth++
			continue
		case r == '\r':
			continue
		case r == ' ' || r == '\t' || r == 0x00A0 || r == 0x3000:
			space = true
			continue
		}
		if r >= 0x80 {
			if r = foldRune(r); r < 0 {
				continue
			}
		} else if r >= 'A' && r <= 'Z' {
			r += 'a' - 'A'
		}
		if space {
			if sb.Len() > 0 {
				sb.WriteByte(' ')
			}
			space = false
		}
		sb.WriteRune(r)
	}
	if tags.Len() > 0 {
		sb.WriteByte('\n')
		sb.WriteString(strings.ToLower(tags.String()))
	}
	return sb.String(), h
}

func headCapN(text string, n int) string {
	if len(text) <= n {
		return text
	}
	return strings.ToValidUTF8(text[:n], "")
}

func tailCapN(text string, n int) string {
	if len(text) <= n {
		return text
	}
	return strings.ToValidUTF8(text[len(text)-n:], "")
}

// runInjection evaluates a prompt_injection guardrail over text and folds the outcome into v. It
// returns true when the request is to be blocked. In the output stage a text of unstated origin is
// model output, which is never scanned: a model explaining what an injection looks like is not one.
func (g *guard) runInjection(ctx context.Context, stage, text string, v *Verdict) bool {
	o := originOf(ctx)
	if o == OriginUnknown && stage == stageOutput {
		o = OriginModel
	}
	f, threshold, ok := g.inj.scan(o, text)
	if !ok || f.score < threshold {
		return false
	}
	for _, id := range f.rules {
		v.addHit(Hit{Guardrail: g.name, Category: f.family, Match: id})
	}
	if g.action != actBlock {
		return false
	}
	msg := "请求内容疑似包含提示词注入，已被拦截"
	if isIndirect(o) {
		msg = "外部内容（" + injOriginLabel(o) + "）疑似包含提示词注入，已被拦截"
	}
	v.block(g, stage, f.family, msg)
	return true
}

func injOriginLabel(o Origin) string {
	switch o {
	case OriginTool:
		return "工具返回"
	case OriginDocument:
		return "附件文档"
	case OriginTranscript:
		return "音频转写"
	}
	return "输入"
}
