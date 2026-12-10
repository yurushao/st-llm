package autoroute

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// keyword is a pre-lowered matcher. Single ASCII-ish words match on word boundaries ("api" must not match
// "capital"); phrases containing a space and keywords containing CJK match as plain substrings (CJK is
// written without spaces, so word boundaries never occur inside it). Same rule as LiteLLM's scorer.
type keyword struct {
	text     string
	boundary bool
}

func compileKeywords(words []string) []keyword {
	out := make([]keyword, 0, len(words))
	seen := make(map[string]bool, len(words))
	for _, w := range words {
		w = strings.ToLower(strings.TrimSpace(w))
		if w == "" || seen[w] {
			continue
		}
		seen[w] = true
		out = append(out, keyword{text: w, boundary: !strings.Contains(w, " ") && !hasCJK(w)})
	}
	return out
}

func hasCJK(s string) bool {
	for _, r := range s {
		if isCJK(r) {
			return true
		}
	}
	return false
}

func isCJK(r rune) bool {
	return unicode.Is(unicode.Han, r) || unicode.Is(unicode.Hiragana, r) || unicode.Is(unicode.Katakana, r) || unicode.Is(unicode.Hangul, r)
}

func isWordRune(r rune) bool { return r == '_' || unicode.IsLetter(r) || unicode.IsDigit(r) }

// match reports whether the keyword occurs in lower (already lower-cased text).
func (k keyword) match(lower string) bool {
	if !k.boundary {
		return strings.Contains(lower, k.text)
	}
	for from := 0; from <= len(lower)-len(k.text); {
		i := strings.Index(lower[from:], k.text)
		if i < 0 {
			return false
		}
		start := from + i
		end := start + len(k.text)
		before, _ := utf8.DecodeLastRuneInString(lower[:start])
		after, _ := utf8.DecodeRuneInString(lower[end:])
		// A boundary is required only next to a word character of the keyword itself ("c++" ends in a
		// non-word character and needs none there).
		first, _ := utf8.DecodeRuneInString(k.text)
		last, _ := utf8.DecodeLastRuneInString(k.text)
		okBefore := start == 0 || !isWordRune(first) || !isWordRune(before)
		okAfter := end == len(lower) || !isWordRune(last) || !isWordRune(after)
		if okBefore && okAfter {
			return true
		}
		from = start + 1
	}
	return false
}

// countMatches returns how many of the keywords occur and the first few that did (for the decision reason).
func countMatches(kws []keyword, lower string, keep int) (int, []string) {
	n := 0
	var hits []string
	for _, k := range kws {
		if k.match(lower) {
			n++
			if len(hits) < keep {
				hits = append(hits, k.text)
			}
		}
	}
	return n, hits
}

func firstMatch(kws []keyword, lower string) (string, bool) {
	for _, k := range kws {
		if k.match(lower) {
			return k.text, true
		}
	}
	return "", false
}

// Default keyword lists of the complexity heuristic. They cover the same four dimensions as LiteLLM's
// scorer (code, reasoning markers, technical terms, simple indicators) and add Chinese vocabulary; each
// list can be replaced through complexity_router_config (code_keywords, reasoning_keywords,
// technical_keywords, simple_keywords).
var (
	defaultCodeKeywords = []string{
		"function", "class", "def", "const", "let", "var", "import", "export", "return", "async", "await",
		"try", "catch", "exception", "error", "debug", "api", "endpoint", "request", "response", "database",
		"sql", "query", "schema", "algorithm", "implement", "refactor", "optimize", "python", "javascript",
		"typescript", "java", "rust", "golang", "react", "vue", "angular", "node", "docker", "kubernetes",
		"git", "commit", "merge", "branch", "pull request", "stack trace", "compile", "unit test",
		"代码", "函数", "接口", "报错", "异常", "调试", "数据库", "算法", "重构", "脚本", "编译", "单元测试", "堆栈", "源码",
	}
	defaultReasoningKeywords = []string{
		"step by step", "think through", "let's think", "reason through", "analyze this", "break down",
		"explain your reasoning", "show your work", "chain of thought", "think carefully", "consider all",
		"evaluate", "pros and cons", "compare and contrast", "weigh the options", "logical", "deduce", "infer",
		"conclude", "prove", "derive",
		"一步一步", "逐步", "分步", "推理", "论证", "证明", "推导", "深入分析", "仔细思考", "权衡", "利弊", "优缺点", "对比分析",
	}
	defaultTechnicalKeywords = []string{
		"architecture", "distributed", "scalable", "microservice", "machine learning", "neural network",
		"deep learning", "encryption", "authentication", "authorization", "performance", "latency",
		"throughput", "benchmark", "concurrency", "parallel", "threading", "memory", "cpu", "gpu",
		"optimization", "protocol", "tcp", "http", "grpc", "websocket", "container", "orchestration",
		"consistency", "fault tolerance", "consensus",
		"架构", "分布式", "微服务", "机器学习", "神经网络", "深度学习", "加密", "鉴权", "性能", "延迟", "吞吐", "并发",
		"多线程", "内存", "协议", "容器", "一致性", "高可用", "容错", "集群",
	}
	defaultSimpleKeywords = []string{
		"what is", "what's", "define", "definition of", "who is", "who was", "when did", "when was",
		"where is", "where was", "how many", "how much", "yes or no", "true or false", "simple", "brief",
		"short", "quick", "hello", "hi", "hey", "thanks", "thank you", "goodbye", "bye", "okay",
		"你好", "您好", "谢谢", "再见", "是什么", "什么是", "是谁", "多少", "几点", "简单", "简要", "翻译一下",
	}
)
