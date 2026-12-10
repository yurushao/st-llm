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
}

var presets = map[string]Preset{
	// ---- 境内 ----
	"deepseek":    {Label: "DeepSeek", APIBase: "https://api.deepseek.com/v1", Format: core.FormatOpenAI, Region: core.RegionCN},
	"dashscope":   {Label: "阿里云百炼 / 通义千问", APIBase: "https://dashscope.aliyuncs.com/compatible-mode/v1", Format: core.FormatOpenAI, Region: core.RegionCN},
	"zhipu":       {Label: "智谱 GLM", APIBase: "https://open.bigmodel.cn/api/paas/v4", Format: core.FormatOpenAI, Region: core.RegionCN},
	"moonshot":    {Label: "月之暗面 Kimi", APIBase: "https://api.moonshot.cn/v1", Format: core.FormatOpenAI, Region: core.RegionCN},
	"volcengine":  {Label: "火山引擎方舟 / 豆包", APIBase: "https://ark.cn-beijing.volces.com/api/v3", Format: core.FormatOpenAI, Region: core.RegionCN},
	"qianfan":     {Label: "百度千帆 / 文心", APIBase: "https://qianfan.baidubce.com/v2", Format: core.FormatOpenAI, Region: core.RegionCN},
	"hunyuan":     {Label: "腾讯混元", APIBase: "https://api.hunyuan.cloud.tencent.com/v1", Format: core.FormatOpenAI, Region: core.RegionCN},
	"minimax":     {Label: "MiniMax", APIBase: "https://api.minimaxi.com/v1", Format: core.FormatOpenAI, Region: core.RegionCN},
	"siliconflow": {Label: "硅基流动", APIBase: "https://api.siliconflow.cn/v1", Format: core.FormatOpenAI, Region: core.RegionCN},
	"stepfun":     {Label: "阶跃星辰", APIBase: "https://api.stepfun.com/v1", Format: core.FormatOpenAI, Region: core.RegionCN},
	"lingyi":      {Label: "零一万物", APIBase: "https://api.lingyiwanwu.com/v1", Format: core.FormatOpenAI, Region: core.RegionCN},
	"baichuan":    {Label: "百川智能", APIBase: "https://api.baichuan-ai.com/v1", Format: core.FormatOpenAI, Region: core.RegionCN},
	"spark":       {Label: "讯飞星火", APIBase: "https://spark-api-open.xf-yun.com/v1", Format: core.FormatOpenAI, Region: core.RegionCN},
	"sensenova":   {Label: "商汤日日新", APIBase: "https://api.sensenova.cn/compatible-mode/v1", Format: core.FormatOpenAI, Region: core.RegionCN},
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
	for name, p := range presets {
		p.Name = name
		presets[name] = p
	}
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
