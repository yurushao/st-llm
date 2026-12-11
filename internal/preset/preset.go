// Package preset lists built-in provider presets (base URL, wire format, region).
// Base URLs follow each vendor's public OpenAI-compatible endpoint; every one can be overridden with api_base.
package preset

import (
	"sort"
	"strings"

	"stllm/internal/core"
)

// Preset describes how to reach a provider by default.
type Preset struct {
	Name    string
	Label   string // 中文名称
	APIBase string
	Format  string
	Region  string
	// NoStreamUsage marks providers known to reject stream_options.include_usage.
	NoStreamUsage bool
	// ResponsesAPI marks providers whose preset base URL natively serves the OpenAI Responses API. Only set for
	// providers where every chat model is reachable through it; everything else is bridged unless the deployment
	// opts in with params.responses_api.
	ResponsesAPI bool
	// Adapter names the native wire adapter (internal/provider/adapter*.go) that serves this provider's chat and
	// embeddings endpoints: the gateway pipeline still speaks Format (OpenAI) and the adapter translates to the
	// provider's own API. "" = the provider is OpenAI-compatible as it is.
	Adapter string
	// Rerank is the provider's rerank request dialect (convert.RerankDialects); "" = generic (Cohere / Jina style
	// body forwarded as sent). Responses of every dialect are normalised to the Cohere shape.
	Rerank string
	// Docs is the official documentation page on which the base URL and the authentication scheme were read;
	// "" for presets that take an operator-supplied api_base and for the one preset whose page could not be opened.
	Docs string
	// DocsRendered marks a Docs page that is rendered by JavaScript: it was read through a fetch tool and the
	// URL could not be found with a plain HTTP fetch of the page.
	DocsRendered bool
	// Evidence says how far the default URL is supported (evidence.go): "probed", "docs", "unverified" or ""
	// (no default URL). It is derived at start-up from Docs and probe_results.json, never written by hand.
	Evidence string
	// Probe is the preset's row of probe_results.json when one exists for the current APIBase.
	Probe ProbeResult
	// ProbeEndpoint is the endpoint tools/provider-probe requests for a provider without a chat endpoint
	// ("embeddings"); "" = chat.
	ProbeEndpoint string
	// ProbeModel is a model id taken from the Docs page, sent by tools/provider-probe to providers that look
	// the model up before they check the key (an unknown model would be answered 404 / 400); "" = "probe".
	ProbeModel string
	// Note is a short operator-facing remark (regional variants, model naming, caveats).
	Note string
}

var presets = map[string]Preset{
	// ---- 境内 ----
	"deepseek":    {Label: "DeepSeek", APIBase: "https://api.deepseek.com", Format: core.FormatOpenAI, Region: core.RegionCN},
	"dashscope":   {Label: "阿里云百炼 / 通义千问", APIBase: "https://dashscope.aliyuncs.com/compatible-mode/v1", Format: core.FormatOpenAI, Region: core.RegionCN},
	"zhipu":       {Label: "智谱 GLM", APIBase: "https://open.bigmodel.cn/api/paas/v4", Format: core.FormatOpenAI, Region: core.RegionCN},
	"moonshot":    {Label: "月之暗面 Kimi", APIBase: "https://api.moonshot.cn/v1", Format: core.FormatOpenAI, Region: core.RegionCN},
	"volcengine":  {Label: "火山引擎方舟 / 豆包", APIBase: "https://ark.cn-beijing.volces.com/api/v3", Format: core.FormatOpenAI, Region: core.RegionCN},
	"qianfan":     {Label: "百度千帆 / 文心", APIBase: "https://qianfan.baidubce.com/v2", Format: core.FormatOpenAI, Region: core.RegionCN},
	"hunyuan":     {Label: "腾讯混元", APIBase: "https://api.hunyuan.cloud.tencent.com/v1", Format: core.FormatOpenAI, Region: core.RegionCN},
	"minimax":     {Label: "MiniMax", APIBase: "https://api.minimax.cn/v1", Format: core.FormatOpenAI, Region: core.RegionCN},
	"siliconflow": {Label: "硅基流动", APIBase: "https://api.siliconflow.cn/v1", Format: core.FormatOpenAI, Region: core.RegionCN},
	"stepfun":     {Label: "阶跃星辰", APIBase: "https://api.stepfun.com/v1", Format: core.FormatOpenAI, Region: core.RegionCN},
	// 零一万物: the open platform stopped serving API calls on 2026-09-03 (more.go, builtinEvidence), so the preset
	// keeps its name for existing configs but no longer has a default URL.
	"lingyi":    {Label: "零一万物 (开放平台已停止服务)", APIBase: "", Format: core.FormatOpenAI, Region: core.RegionCN},
	"baichuan":  {Label: "百川智能", APIBase: "https://api.baichuan-ai.com/v1", Format: core.FormatOpenAI, Region: core.RegionCN},
	"spark":     {Label: "讯飞星火", APIBase: "https://spark-api-open.xf-yun.com/v1", Format: core.FormatOpenAI, Region: core.RegionCN},
	"sensenova": {Label: "商汤日日新", APIBase: "https://api.sensenova.cn/compatible-mode/v2", Format: core.FormatOpenAI, Region: core.RegionCN},
	// ---- 境外 ----
	"openai":    {Label: "OpenAI", APIBase: "https://api.openai.com/v1", Format: core.FormatOpenAI, Region: core.RegionGlobal, ResponsesAPI: true},
	"anthropic": {Label: "Anthropic Claude", APIBase: "https://api.anthropic.com", Format: core.FormatAnthropic, Region: core.RegionGlobal},
	"azure":     {Label: "Azure OpenAI", APIBase: "", Format: core.FormatAzure, Region: core.RegionGlobal, ResponsesAPI: true},
	"gemini":    {Label: "Google Gemini (OpenAI 兼容)", APIBase: "https://generativelanguage.googleapis.com/v1beta/openai", Format: core.FormatOpenAI, Region: core.RegionGlobal},
	// Native Google / AWS wire formats (the "gemini" preset above stays on Google's OpenAI-compatible endpoint).
	"gemini_native": {Label: "Google Gemini (原生 generateContent)", APIBase: "https://generativelanguage.googleapis.com/v1beta", Format: core.FormatGemini, Region: core.RegionGlobal},
	"vertex_ai":     {Label: "Google Vertex AI (Gemini / Claude)", APIBase: "", Format: core.FormatGemini, Region: core.RegionGlobal},
	"bedrock":       {Label: "AWS Bedrock (Converse / InvokeModel)", APIBase: "", Format: core.FormatBedrock, Region: core.RegionGlobal},
	"openrouter":    {Label: "OpenRouter", APIBase: "https://openrouter.ai/api/v1", Format: core.FormatOpenAI, Region: core.RegionGlobal},
	"xai":           {Label: "xAI Grok", APIBase: "https://api.x.ai/v1", Format: core.FormatOpenAI, Region: core.RegionGlobal},
	"mistral":       {Label: "Mistral", APIBase: "https://api.mistral.ai/v1", Format: core.FormatOpenAI, Region: core.RegionGlobal},
	"groq":          {Label: "Groq", APIBase: "https://api.groq.com/openai/v1", Format: core.FormatOpenAI, Region: core.RegionGlobal},
	// ---- 私有化 ----
	"ollama":           {Label: "Ollama", APIBase: "http://127.0.0.1:11434/v1", Format: core.FormatOpenAI, Region: core.RegionPrivate},
	"vllm":             {Label: "vLLM", APIBase: "", Format: core.FormatOpenAI, Region: core.RegionPrivate},
	"xinference":       {Label: "Xinference", APIBase: "", Format: core.FormatOpenAI, Region: core.RegionPrivate},
	"custom":           {Label: "自定义 OpenAI 兼容", APIBase: "", Format: core.FormatOpenAI, Region: core.RegionPrivate},
	"custom_anthropic": {Label: "自定义 Anthropic 兼容", APIBase: "", Format: core.FormatAnthropic, Region: core.RegionPrivate},
}

var aliases = map[string]string{
	"qwen": "dashscope", "aliyun": "dashscope", "bailian": "dashscope", "tongyi": "dashscope",
	"glm": "zhipu", "zhipuai": "zhipu", "bigmodel": "zhipu",
	"kimi": "moonshot", "doubao": "volcengine", "ark": "volcengine", "volc": "volcengine",
	"baidu": "qianfan", "ernie": "qianfan", "wenxin": "qianfan",
	"tencent": "hunyuan", "yi": "lingyi", "lingyiwanwu": "lingyi", "xfyun": "spark", "xunfei": "spark",
	"claude": "anthropic", "google": "gemini", "grok": "xai",
	"google_ai_studio": "gemini_native", "gemini-native": "gemini_native", "vertex": "vertex_ai", "vertex-ai": "vertex_ai",
	"vertex_ai_beta": "vertex_ai", "aws": "bedrock", "aws_bedrock": "bedrock", "bedrock_converse": "bedrock",
	"openai_compatible": "custom", "openai-compatible": "custom", "hosted_vllm": "vllm",
}

func init() {
	for name, p := range morePresets { // more.go
		if _, dup := presets[name]; dup {
			panic("preset: duplicate " + name)
		}
		presets[name] = p
	}
	for name, e := range builtinEvidence {
		p, ok := presets[name]
		if !ok {
			panic("preset: evidence for unknown preset " + name)
		}
		p.Docs, p.Evidence = e[0], e[1]
		if len(e) > 2 {
			p.Note = e[2]
		}
		if len(e) > 3 {
			p.Rerank = e[3]
		}
		presets[name] = p
	}
	for alias, target := range moreAliases {
		if _, dup := aliases[alias]; dup {
			panic("preset: duplicate alias " + alias)
		}
		if _, ok := presets[target]; !ok {
			panic("preset: alias to unknown preset " + target)
		}
		aliases[alias] = target
	}
	for name, p := range presets {
		p.Name = name
		presets[name] = p
	}
	applyEvidence()       // evidence.go
	applyLiteLLMAliases() // litellm.go
}

// Lookup resolves a provider name or alias.
func Lookup(name string) (Preset, bool) {
	name = strings.ToLower(strings.TrimSpace(name))
	if a, ok := aliases[name]; ok {
		name = a
	}
	p, ok := presets[name]
	return p, ok
}

// All returns every preset sorted by name.
func All() []Preset {
	out := make([]Preset, 0, len(presets))
	for _, p := range presets {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}
