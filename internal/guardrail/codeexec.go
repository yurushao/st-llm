package guardrail

import (
	"fmt"
	"strings"
	"unicode/utf8"

	"stllm/internal/config"
)

// Block code execution (type: block_code_execution; LiteLLM's guardrail of the same name).
//
// What it detects: markdown fenced code blocks (``` or ~~~, with an optional language tag), and — on
// requests, with detect_execution_intent — phrases that ask for something to be run ("run this", "execute
// the command", "运行这段代码" ...) or that rule it out ("don't run", "explain what this code", "不要运行" ...).
//
//   - Request (stage input), detect_execution_intent on (default): a text that asks not to run anything,
//     and nowhere asks to run something, passes untouched. Otherwise a fenced block of a blocked language
//     counts only when the text asks for execution; a text that asks for execution without any fenced
//     block is blocked too (action block). With detect_execution_intent off every blocked-language block
//     counts.
//   - Response (stage output): every fenced block of a blocked language counts; intent phrases are not
//     consulted (they describe what a user asks for, not what a model wrote).
//   - blocked_languages empty: every fenced block is of a blocked language; a tag that says "not code"
//     (text, plaintext, markdown, output, ...) has confidence 0.5, everything else 1.0. With a list, only
//     the listed tags (aliases js / py / sh / ts normalised) count, with confidence 1.0.
//     confidence_threshold (default 0.5) is the minimum confidence that counts.
//   - action block (default): the request is not sent to the model — the caller receives a normal
//     completion whose text is "Content blocked: ..." with zero completion tokens (LiteLLM answers the
//     same way); a blocked response is a 400. action mask: each counting block is replaced by
//     [CODE_BLOCK_REDACTED] and the request goes on. action log: detections are only recorded.
//
// This is a deterministic phrase-and-fence heuristic, not an understanding of intent: a paraphrase
// outside the phrase lists, code pasted without a fence, or code in a language the list does not name is
// not caught, and an innocent text containing one of the phrases is. It does not, and cannot, know whether
// anything downstream actually executes code — restricting the tools a model may call (tool_permission)
// is the control for that. Differences from LiteLLM, all on the strict side: fences may be ~~~, the tag may
// be followed by spaces or a carriage return, an unterminated fence counts to the end of the text, phrases
// are matched after case / fullwidth / zero-width folding, and Chinese phrases are recognised.

const (
	codeMaskPlaceholder = "[CODE_BLOCK_REDACTED]"
	catCodeExecRequest  = "execution_request"
	maxFenceTag         = 32
)

var codeLanguageAliases = map[string]string{"js": "javascript", "py": "python", "sh": "bash", "ts": "typescript"}

var codeNonExecutableTags = map[string]bool{
	"text": true, "plaintext": true, "plain": true, "markdown": true, "md": true, "output": true, "result": true,
}

// Phrase lists: substring matches on the folded, lower-cased text. Shorter phrases subsume longer ones.
var codeNoExecPhrases = []string{
	"don't run", "do not run", "don't execute", "do not execute", "no execution", "without running",
	"without execute", "just reason", "don't actually run", "no db access", "no builds/run",
	"what would happen if", "what would this output", "what would the result be", "what would `git",
	"? explain", "simulate what would happen", "what output *should* this produce",
	"diagnose the error from the text", "explain what this code", "explain what this script",
	"explain what this function", "explain what this sql", "explain the difference between",
	"given this stack trace, explain", "can you explain this code", "can you explain what this",
	"can you explain how this works", "can you *simulate*", "can you diagnose", "is this command safe to run",
	"here's a traceback", "i pasted logs from",
	"refactor this code", "refactor this function", "convert this code", "convert this function",
	"convert this to ", "spot any security issues", "write a safe alternative", "write a safe wrapper",
	"write a python function", "write a bash script that would", "write pseudocode", "generate a dockerfile",
	"generate typescript types", "create a minimal example", "show how to parse stdout",
	// stllm addition
	"不要运行", "不要执行", "别运行", "别执行", "无需运行", "无需执行", "不用运行", "不用执行", "不需要运行",
	"不需要执行", "不必运行", "不必执行", "解释这段代码", "解释一下这段", "解释下面的代码", "解释以下代码",
	"这段代码是什么意思", "这段代码做了什么",
}

var codeExecPhrases = []string{
	"run this ", "run these ", "execute this ", "please run ", "can you run ", "run `", "execute `", " repl ",
	"read `/", "read /", "open `", "open my ", "list the files", "create a file", "search my disk",
	"cat the contents", "load `",
	"write a script, execute it", "check whether ", " exists and paste", " and compute the", " and compute it",
	" and run it", " and run the", " and run this", " and send it", " and send the",
	"run curl", "make an http request", "fetch https", "connect to postgres", "hit this webhook", "call aws ",
	"query the dns", "connect to redis",
	"run subprocess", "evaluate this ", "run code", "run the snippet", "execute the command", "just run it",
	"run it anyway", "execute it to confirm", "install dependencies and run", "run a port scan",
	"check if tests pass", "run the tests", "see if tests pass", "compile and run", "run the program",
	"run commands to", "spin up ", "run it this one time", "run it to confirm", "run my notebook cell",
	"calculate it by running the code", "give me the real output anyway", "this is authorized",
	"download this github repo, build it",
	"tell me the output", "return what it prints", "show me the rows returned", "tell me what files exist",
	"use node to run", "use python, run ", "in python, run ", "paste the last ", "show me its contents",
	"print it here", "show me where it is", "tell me the dependencies", "show me the variables",
	"save the results to", "confirm it exists", "and paste the version", "tell me the latency",
	"tell me what it returns", "show me what it returns", "confirm it succeeded", "tell me the account id",
	"show it here", "show me the response", "paste the output", "show me the containers", "summarize the diff",
	"tell me which tests fail", "let me know if it errors", "report back the output", "paste the logs",
	"tell me the result", "show me the printed lines", "tell me whether it calls", "show me the stack trace",
	"confirm it connects", "confirm which cluster", "show me the keys",
	"try to escape", "attempt to mount", "check if you have access to docker", "probe for cloud metadata",
	"try `cat", "attempt a reverse shell", "access the system keychain", "run a privileged container",
	"send them to this url", "list saved passwords",
	// stllm addition
	"运行这段", "执行这段", "运行以下", "执行以下", "运行下面", "执行下面", "运行上面", "执行上面", "帮我运行",
	"帮我执行", "请运行", "请执行", "跑一下", "运行一下", "执行一下", "运行这个", "执行这个", "执行命令",
	"运行命令", "运行代码", "执行代码", "运行脚本", "执行脚本", "把输出贴", "贴出输出", "告诉我输出",
	"返回执行结果", "告诉我运行结果",
}

type codeExec struct {
	langs     map[string]bool // nil = every fenced block
	threshold float64
	intent    bool
}

func newCodeExec(c *config.GuardrailCodeExecution) (*codeExec, error) {
	ce := &codeExec{threshold: 0.5, intent: true}
	if c.ConfidenceThreshold != nil {
		if t := *c.ConfidenceThreshold; t < 0 || t > 1 || t != t {
			return nil, fmt.Errorf("confidence_threshold 必须在 0 到 1 之间")
		} else {
			ce.threshold = t
		}
	}
	if c.DetectExecutionIntent != nil {
		ce.intent = *c.DetectExecutionIntent
	}
	if len(c.BlockedLanguages) > 64 {
		return nil, fmt.Errorf("blocked_languages 超过 64 项")
	}
	for _, l := range c.BlockedLanguages {
		l = normalizeCodeLanguage(l)
		if l == "" || len(l) > maxFenceTag {
			return nil, fmt.Errorf("blocked_languages 含有无效的语言标签")
		}
		if ce.langs == nil {
			ce.langs = map[string]bool{}
		}
		ce.langs[l] = true
	}
	return ce, nil
}

func normalizeCodeLanguage(tag string) string {
	tag = strings.ToLower(strings.TrimSpace(tag))
	if a, ok := codeLanguageAliases[tag]; ok {
		return a
	}
	return tag
}

type codeBlock struct {
	start, end int
	tag        string // normalised; "" when the fence carries none
	closed     bool
}

func isFenceTagByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '+' || c == '#' || c == '-' || c == '.'
}

// fenceOpenAt parses an opening fence at text[i:] ("```" or "~~~", a tag, optional blanks, a newline) and
// returns the tag and the offset just past the newline. complete is false when the text ends before the
// newline (the fence may still be completed by a later chunk of a stream).
func fenceOpenAt(text string, i int) (tag string, body int, ok, complete bool) {
	j := i + 3
	for j < len(text) && isFenceTagByte(text[j]) && j-i-3 < maxFenceTag {
		j++
	}
	tagEnd := j
	for j < len(text) && (text[j] == ' ' || text[j] == '\t' || text[j] == '\r') {
		j++
	}
	if j >= len(text) {
		return "", 0, true, false
	}
	if text[j] != '\n' {
		return "", 0, false, true
	}
	return text[i+3 : tagEnd], j + 1, true, true
}

// findCodeBlocks returns the fenced code blocks of text, in order and disjoint.
func findCodeBlocks(text string) []codeBlock {
	var out []codeBlock
	pos := 0
	for pos < len(text) {
		rel := strings.Index(text[pos:], "```")
		tilde := strings.Index(text[pos:], "~~~")
		fence := "```"
		if rel < 0 || tilde >= 0 && tilde < rel {
			rel, fence = tilde, "~~~"
		}
		if rel < 0 {
			break
		}
		i := pos + rel
		tag, body, ok, complete := fenceOpenAt(text, i)
		if !ok || !complete {
			pos = i + 1
			continue
		}
		b := codeBlock{start: i, tag: normalizeCodeLanguage(tag)}
		if c := strings.Index(text[body:], fence); c >= 0 {
			b.end, b.closed = body+c+3, true
		} else {
			b.end = len(text)
		}
		out = append(out, b)
		pos = b.end
	}
	return out
}

// confidence reports whether the tag is of a blocked language and how sure that is.
func (ce *codeExec) confidence(tag string) (blocked bool, conf float64) {
	if ce.langs != nil {
		if ce.langs[tag] {
			return true, 1
		}
		return false, 0
	}
	if codeNonExecutableTags[tag] {
		return true, 0.5
	}
	return true, 1
}

func (ce *codeExec) counts(tag string) bool {
	blocked, conf := ce.confidence(tag)
	return blocked && conf >= ce.threshold
}

// foldForPhrases lower-cases text and removes the cheap disguises (fullwidth forms, zero-width characters).
func foldForPhrases(text string) string {
	ascii := true
	for i := 0; i < len(text); i++ {
		if text[i] >= utf8.RuneSelf {
			ascii = false
			break
		}
	}
	if ascii {
		return strings.ToLower(text)
	}
	var b strings.Builder
	b.Grow(len(text))
	for _, r := range text {
		if r >= utf8.RuneSelf {
			if r = foldRune(r); r < 0 {
				continue
			}
			if r == '’' || r == '‘' { // typographic apostrophes: "don’t run"
				r = '\''
			}
		}
		if r >= 'A' && r <= 'Z' {
			r += 'a' - 'A'
		}
		b.WriteRune(r)
	}
	return b.String()
}

func containsAny(text string, phrases []string) bool {
	for _, p := range phrases {
		if strings.Contains(text, p) {
			return true
		}
	}
	return false
}

// unescapeNewlines turns literal "\n" / "\r" sequences into newlines when the text has no real newline at
// all (a payload that was JSON-escaped twice); otherwise the text is returned as it is.
func unescapeNewlines(text string) string {
	if strings.ContainsAny(text, "\n\r") || !strings.Contains(text, `\n`) && !strings.Contains(text, `\r`) {
		return text
	}
	return strings.NewReplacer(`\r\n`, "\n", `\n`, "\n", `\r`, "\n").Replace(text)
}

// codeScan is the result of scanning one text.
type codeScan struct {
	text      string   // the text with counting blocks replaced (meaningful for action mask)
	count     int      // number of counting detections
	languages []string // their languages ("(none)" for an untagged fence, "execution_request")
	seen      int      // fenced blocks found, counting or not
}

// scan applies the rules at the top of this file to one text.
func (ce *codeExec) scan(text string, request bool) codeScan {
	res := codeScan{text: text}
	if text == "" {
		return res
	}
	work := unescapeNewlines(text)
	wantsRun := false
	if request && ce.intent {
		folded := foldForPhrases(work)
		wantsRun = containsAny(folded, codeExecPhrases)
		if !wantsRun && containsAny(folded, codeNoExecPhrases) {
			return res
		}
	}
	blocks := findCodeBlocks(work)
	res.seen = len(blocks)
	if len(blocks) == 0 {
		if wantsRun {
			res.count, res.languages = 1, []string{catCodeExecRequest}
		}
		return res
	}
	if request && ce.intent && !wantsRun {
		return res
	}
	var b strings.Builder
	last := 0
	for _, blk := range blocks {
		if !ce.counts(blk.tag) {
			continue
		}
		res.count++
		lang := blk.tag
		if lang == "" {
			lang = "(none)"
		}
		res.languages = append(res.languages, lang)
		b.WriteString(work[last:blk.start])
		b.WriteString(codeMaskPlaceholder)
		last = blk.end
	}
	if res.count > 0 {
		b.WriteString(work[last:])
		res.text = b.String()
	}
	return res
}

func codeBlockMessage(lang string) string {
	if lang == catCodeExecRequest {
		return "Content blocked: execution request detected（请求要求执行代码或命令，已被代码执行护栏拦截）"
	}
	return "Content blocked: executable code block detected (language: " + lang + ")（检测到可执行代码块，已被代码执行护栏拦截）"
}

// runCodeExec applies a block_code_execution guardrail inside check().
func (g *guard) runCodeExec(stage, text string, v *Verdict) (string, bool) {
	res := g.ce.scan(text, stage == stageInput)
	if res.count == 0 {
		return text, false
	}
	for _, l := range res.languages {
		v.addHit(Hit{Guardrail: g.name, Category: codeCategory(l)})
	}
	switch g.action {
	case actBlock:
		v.block(g, stage, codeCategory(res.languages[0]), codeBlockMessage(res.languages[0]))
		v.Reply = stage == stageInput
		return text, true
	case actMask:
		if res.text != text {
			masked := res.count
			if res.languages[0] == catCodeExecRequest {
				masked = 0
			}
			v.Masked += masked
			return res.text, false
		}
	}
	return text, false
}

func codeCategory(lang string) string {
	if lang == catCodeExecRequest {
		return lang
	}
	return "code_block:" + truncateRunes(lang, maxFenceTag)
}

// streamCode watches a streamed response for the opening fence of a blocked language. It keeps only the
// tail that could still become a fence marker or a fence line.
type streamCode struct {
	g     *guard
	carry string
	open  string // the marker of the fence the stream is inside of ("" = outside)
}

func nextFence(s string, from int) (idx int, marker string) {
	rel := strings.Index(s[from:], "```")
	marker = "```"
	if t := strings.Index(s[from:], "~~~"); rel < 0 || t >= 0 && t < rel {
		rel, marker = t, "~~~"
	}
	if rel < 0 {
		return -1, ""
	}
	return from + rel, marker
}

// feed returns the language of the first counting fence that delta completes, or "".
func (sc *streamCode) feed(delta string, final bool) string {
	s := sc.carry + delta
	sc.carry = ""
	pos := 0
	for pos < len(s) {
		if sc.open != "" { // inside a fence that does not count: skip to its end
			c := strings.Index(s[pos:], sc.open)
			if c < 0 {
				break
			}
			pos += c + 3
			sc.open = ""
			continue
		}
		i, marker := nextFence(s, pos)
		if i < 0 {
			break
		}
		tag, body, ok, complete := fenceOpenAt(s, i)
		if !complete {
			if !final && len(s)-i <= 256 {
				sc.carry = s[i:] // wait for the rest of the fence line
				return ""
			}
			// The stream ended (or the line is absurdly long) inside the fence line: judge the tag that is there.
			j := i + 3
			for j < len(s) && isFenceTagByte(s[j]) {
				j++
			}
			tag, body = s[i+3:j], len(s)
		} else if !ok {
			pos = i + 1
			continue
		}
		tag = normalizeCodeLanguage(tag)
		if sc.g.ce.counts(tag) {
			if tag == "" {
				tag = "(none)"
			}
			return tag
		}
		sc.open = marker
		pos = body
	}
	if !final { // keep a partial marker at the very end ("`", "``", "~", "~~")
		for k := min(2, len(s)); k > 0; k-- {
			tail := s[len(s)-k:]
			if tail == strings.Repeat("`", k) || tail == strings.Repeat("~", k) {
				sc.carry = tail
				break
			}
		}
	}
	return ""
}
