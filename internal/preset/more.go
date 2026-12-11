package preset

import "stllm/internal/core"

// Provider presets beyond the original built-in ones.
//
// Rule for a default base URL: it is stated on the provider's own documentation page (Docs), fetched on
// 2026-12-10, and — for every preset added from that date on — tools/provider-probe got an invalid key rejected
// at that URL before the preset was added. The declared evidence below only says how the page was read: docs =
// the URL was found in the page with a plain HTTP fetch; rendered = the page is rendered by JavaScript and was
// read through a fetch tool (Preset.DocsRendered). The evidence LEVEL of a preset (probed / docs / unverified) is
// derived from probe_results.json at start-up (evidence.go), never written here. Providers whose URL depends on
// the account (a workspace, a region, an account id) have no default and need api_base; providers that fail the
// rule are not presets at all (see README, "需要自行填写 api_base 的厂商"). None of these was called with a real
// credential.

const (
	docs     = "docs"
	rendered = "docs-rendered"
)

func oa(label, base, region, doc, evidence string) Preset {
	return Preset{Label: label, APIBase: base, Format: core.FormatOpenAI, Region: region, Docs: doc, Evidence: evidence}
}

func with(p Preset, f func(*Preset)) Preset {
	f(&p)
	return p
}

var morePresets = map[string]Preset{
	// ---- 境内 ----
	"infini": oa("无问芯穹 GenStudio", "https://cloud.infini-ai.com/maas/v1", core.RegionCN, "https://docs.infini-ai.com/", docs),
	"qiniu": with(oa("七牛云 AI 大模型推理", "https://api.qnaigc.com/v1", core.RegionGlobal, "https://developer.qiniu.com/aitokenapi/13379/real-time-ai-interface-api", docs), func(p *Preset) {
		p.Note = "聚合 / 转售服务, 可转发至境外模型, 因此按境外处理; 确认数据驻留后可用 region: cn 覆盖"
	}),
	"xfyun_maas": with(oa("讯飞星辰 MaaS", "https://maas-api.cn-huabei-1.xf-yun.com/v2", core.RegionCN, "https://www.xfyun.cn/doc/spark/推理服务-http.html", docs), func(p *Preset) {
		p.Note = "model 填模型卡片上的 modelId; 2026-01-10 之前发布的服务使用 /v1 (api_base 覆盖)"
	}),
	"huawei_maas": with(oa("华为云 ModelArts Studio (MaaS)", "https://api.modelarts-maas.com/openai/v1", core.RegionCN, "https://support.huaweicloud.com/model-call-maas/model-call-021.html", rendered), func(p *Preset) {
		p.Note = "文档注明仅“西南-贵阳一”区域; 盘古大模型为按部署分配的专属地址, 请用 custom + api_base"
	}),
	"huawei_maas_intl": oa("Huawei Cloud MaaS (CN-Hong Kong)", "https://api-ap-southeast-1.modelarts-maas.com/openai/v1", core.RegionGlobal, "https://support.huaweicloud.com/intl/en-us/model-call-maas/model-call-021.html", rendered),
	"tencent_lkeap": with(oa("腾讯云知识引擎原子能力 (OpenAI 兼容)", "https://api.lkeap.cloud.tencent.com/v1", core.RegionCN, "https://cloud.tencent.com/document/product/1772/115969", rendered), func(p *Preset) {
		p.Note = "腾讯文档注明 DeepSeek 相关能力已迁往 TokenHub (见 tencent_tokenhub / tencent_tokenhub_intl 预置)"
	}),
	"dashscope_intl": with(oa("阿里云百炼 国际站 (新加坡)", "https://dashscope-intl.aliyuncs.com/compatible-mode/v1", core.RegionGlobal, "https://help.aliyun.com/zh/model-studio/base-url", docs), func(p *Preset) { p.Rerank = "dashscope" }),
	"dashscope_us":   with(oa("阿里云百炼 美国 (弗吉尼亚)", "https://dashscope-us.aliyuncs.com/compatible-mode/v1", core.RegionGlobal, "https://help.aliyun.com/zh/model-studio/base-url", docs), func(p *Preset) { p.Rerank = "dashscope" }),
	"dashscope_native": with(oa("阿里云百炼 DashScope 原生接口", "https://dashscope.aliyuncs.com/api/v1", core.RegionCN, "https://help.aliyun.com/zh/model-studio/qwen-api-via-dashscope", docs), func(p *Preset) {
		p.Adapter, p.Rerank = "dashscope", "dashscope"
		p.Note = "对话 / 多模态 / 向量 / 重排走原生接口 (兼容模式不提供的参数与模型); 国际站把 api_base 改为 https://dashscope-intl.aliyuncs.com/api/v1"
	}),
	"gitee_ai": with(oa("Gitee AI 模力方舟", "https://api.moark.com/v1", core.RegionCN, "https://moark.com/docs/products/apis/images-vision/text2image", docs), func(p *Preset) {
		p.Note = "地址与 Bearer 鉴权读自其图片生成接口文档; 对话接口文档页未能打开"
	}),
	"zhipu_coding":     oa("智谱 GLM Coding Plan", "https://open.bigmodel.cn/api/coding/paas/v4", core.RegionCN, "https://docs.bigmodel.cn/cn/coding-plan/quick-start", docs),
	"siliconflow_intl": with(oa("SiliconFlow (international)", "https://api.siliconflow.com/v1", core.RegionGlobal, "https://docs.siliconflow.com/en/api-reference/chat-completions/chat-completions", docs), func(p *Preset) { p.Rerank = "siliconflow" }),
	"qihoo360":         oa("360 智脑", "https://api.360.cn/v1", core.RegionCN, "https://ai.360.com/docs/413291997e0", docs),
	"aistudio":         oa("百度 AI Studio 星河", "https://aistudio.baidu.com/llm/lmapi/v3", core.RegionCN, "https://ai.baidu.com/ai-doc/AISTUDIO/rm344erns", docs),
	"modelverse": with(oa("优云智算 UCloud ModelVerse", "https://api.modelverse.cn/v1", core.RegionGlobal, "https://astraflow.ucloud.cn/docs/modelverse/api_doc/common/certificate", docs), func(p *Preset) {
		p.Note = "聚合 / 转售服务, 可转发至境外模型, 因此按境外处理; 确认数据驻留后可用 region: cn 覆盖"
	}),
	"ai302": with(oa("302.AI", "https://api.302.ai/v1", core.RegionGlobal, "https://doc.302.ai/147522039e0.md", docs), func(p *Preset) {
		p.Note = "聚合 / 转售服务, 可转发至境外模型, 因此按境外处理; 确认数据驻留后可用 region: cn 覆盖"
	}),
	// Anthropic-format endpoints of Chinese vendors that document the x-api-key header (the one this gateway
	// sends for format anthropic). Vendors that only document ANTHROPIC_AUTH_TOKEN (Bearer) are in the README list.
	"deepseek_anthropic": {Label: "DeepSeek (Anthropic 兼容)", APIBase: "https://api.deepseek.com/anthropic", Format: core.FormatAnthropic, Region: core.RegionCN,
		Docs: "https://api-docs.deepseek.com/guides/anthropic_api", Evidence: docs},
	"minimax_anthropic": {Label: "MiniMax (Anthropic 兼容)", APIBase: "https://api.minimax.cn/anthropic", Format: core.FormatAnthropic, Region: core.RegionCN,
		Docs: "https://platform.minimax.cn/docs/api-reference/text-anthropic-api", Evidence: docs},
	"zhipu_anthropic": {Label: "智谱 GLM (Anthropic 兼容)", APIBase: "https://open.bigmodel.cn/api/anthropic", Format: core.FormatAnthropic, Region: core.RegionCN,
		Docs: "https://docs.bigmodel.cn/cn/guide/develop/claude/introduction", Evidence: docs},
	"dashscope_anthropic": {Label: "阿里云百炼 (Anthropic 兼容)", APIBase: "https://dashscope.aliyuncs.com/apps/anthropic", Format: core.FormatAnthropic, Region: core.RegionCN,
		Docs: "https://help.aliyun.com/zh/model-studio/anthropic-api-messages", Evidence: docs,
		Note: "文档现推荐按业务空间分配的域名 {WorkspaceId}.cn-beijing.maas.aliyuncs.com/apps/anthropic, 原域名仍可用"},
	"volcengine_anthropic": {Label: "火山引擎方舟 (Anthropic 兼容)", APIBase: "https://ark.cn-beijing.volces.com/api/compatible", Format: core.FormatAnthropic, Region: core.RegionCN,
		Docs: "https://ark.volcengine.com/region:cn-beijing/docs/web-search", Evidence: docs,
		Note: "x-api-key 只出现在该页的 Messages 示例里, 文档没有成文的鉴权说明; Coding Plan 另有地址与密钥"},

	// Added 2026-12-10 from the "需要自行填写 api_base" list: the URL and the Bearer scheme are on the Docs page and
	// tools/provider-probe got the invalid key rejected at that URL.
	"coreshub": oa("基石智算 CoresHub", "https://openapi.coreshub.cn/v1", core.RegionCN, "https://docs.coreshub.cn/console/big_model_server/api_key/api_list/api_intro/", docs),
	"ksyun":    oa("金山云 星流", "https://kspmas.ksyun.com/v1", core.RegionCN, "https://docs.ksyun.com/documents/45802?type=3", docs),
	"ctyun": with(oa("天翼云 息壤 / 星辰 TokenHub", "https://ai.ctaigw.cn/v1", core.RegionCN, "https://www.ctyun.cn/document/11061839/11062312", docs), func(p *Preset) {
		p.Note = "境外区域模型为 https://ai.ctaigw.com/{region}/v1 (amer / eu / as); 旧域名 wishub-x1.ctyun.cn 已不在现行文档中 (TLS 握手失败)"
	}),
	"cmecloud": with(oa("移动云 MoMA 模型服务平台", "https://moma.cmecloud.cn/v1", core.RegionCN, "https://ecloud.10086.cn/op-help-center/doc/article/99330", rendered), func(p *Preset) {
		p.ProbeModel = "deepseek-v3.1" // an unknown model is answered 400 model_not_found before the key is checked
		p.Note = "文档给出的是完整路径 https://moma.cmecloud.cn/v1/chat/completions; 旧的按资源池网关 zhenze-*.cmecloud.cn 正在下线; Token Plan 为 /tokenplan/v1"
	}),
	"jdcloud": with(oa("京东云 JoyAgent (言犀) 模型接口", "https://agentrs.jd.com/api/saas/openai-u/v1", core.RegionCN, "https://docs.jdcloud.com/cn/agents/openaichat", docs), func(p *Preset) {
		p.Note = "这是智能体平台的模型端点 (主机在 jd.com); 未找到独立的言犀 MaaS 文档"
	}),
	"paratera": with(oa("并行智算云 大模型平台", "https://llmapi.paratera.com/v1", core.RegionCN, "https://ai.paratera.com/document/llm/api/assistance/Chatbox", rendered), func(p *Preset) {
		p.Note = "地址只在第三方工具接入页上以字面形式出现, 主 API 文档用占位符 [hostname]/v1"
	}),
	"modelscope": with(oa("ModelScope 魔搭 API-Inference", "https://api-inference.modelscope.cn/v1", core.RegionCN, "https://www.modelscope.cn/docs/model-service/API-Inference/intro.md", docs), func(p *Preset) {
		p.ProbeModel = "Qwen/Qwen3.5-35B-A3B" // an unknown model is answered 400 before the token is checked
		p.Note = "api_key 为 ModelScope Access Token"
	}),
	"tencent_tokenhub": with(oa("腾讯云 TokenHub (广州)", "https://tokenhub.tencentmaas.com/v1", core.RegionCN, "https://cloud.tencent.com/document/product/1823/130079", docs), func(p *Preset) {
		p.Note = "国内站文档 (tencentmaas.com 域名族): 广州为本地址, 新加坡为 https://tokenhub-intl.tencentmaas.com/v1; 国际站文档用另一域名族 tencentcloudmaas.com (见 tencent_tokenhub_intl), 两族是否互通文档未说明"
	}),
	"streamlake_cn": with(oa("快手 StreamLake 万擎 (国内站)", "https://wanqing.streamlakeapi.com/api/gateway/v1/endpoints", core.RegionCN, "https://www.streamlake.com/document/WANQING/me6yi4shauyxx5fhdtv", docs), func(p *Preset) {
		p.Note = "model 为控制台创建的推理接入点 ID (ep-…); Coding Plan 为 …/api/gateway/coding/v1"
	}),
	"xiaomi_mimo": with(oa("小米 MiMo", "https://api.xiaomimimo.com/v1", core.RegionCN, "https://mimo.mi.com/docs/zh-CN/quick-start/faq/api-integration", docs), func(p *Preset) {
		p.Note = "文档写明 api-key 与 Authorization: Bearer 两种请求头均可; Token Plan 为另一组地址 (token-plan-cn.xiaomimimo.com/v1)"
	}),

	// ---- 境外 ----
	"together": with(oa("Together AI", "https://api.together.ai/v1", core.RegionGlobal, "https://docs.together.ai/docs/openai-api-compatibility", docs), func(p *Preset) { p.Rerank = "together" }),
	"fireworks": with(oa("Fireworks AI", "https://api.fireworks.ai/inference/v1", core.RegionGlobal, "https://docs.fireworks.ai/getting-started/quickstart", docs), func(p *Preset) {
		p.ProbeModel = "accounts/fireworks/models/glm-5p3-flash" // an unknown model is answered 404 before the key is checked
	}),
	"deepinfra":  oa("DeepInfra", "https://api.deepinfra.com/v1/openai", core.RegionGlobal, "https://docs.deepinfra.com/chat/overview", docs),
	"perplexity": oa("Perplexity", "https://api.perplexity.ai", core.RegionGlobal, "https://docs.perplexity.ai/guides/chat-completions-guide", docs),
	"cerebras":   oa("Cerebras", "https://api.cerebras.ai/v1", core.RegionGlobal, "https://inference-docs.cerebras.ai/api-reference/chat-completions", docs),
	"nvidia_nim": with(oa("NVIDIA NIM (API Catalog)", "https://integrate.api.nvidia.com/v1", core.RegionGlobal, "https://docs.api.nvidia.com/nim/reference/meta-llama-3_3-70b-instruct-infer", docs), func(p *Preset) {
		p.ProbeModel = "meta/llama-3.3-70b-instruct" // an unknown model is answered "404 page not found"
		p.Note = "文档给出的是完整路径 https://integrate.api.nvidia.com/v1/chat/completions"
	}),
	"novita": oa("Novita AI", "https://api.novita.ai/openai/v1", core.RegionGlobal, "https://docs.novita.ai/guides/llm-api", docs),
	"ppio": with(oa("PPIO", "https://api.ppio.com/openai/v1", core.RegionGlobal, "https://ppio.com/docs/model/llm", docs), func(p *Preset) {
		p.Note = "读自 ppio.com 文档 (ppinfra.com / ppio.cn 的文档现已重定向到 ppio.com); 旧国内站地址 api.ppinfra.com/v3/openai 在现行文档中找不到, 需要时用 api_base 指定"
	}),
	"nebius":      oa("Nebius Token Factory", "https://api.tokenfactory.nebius.com/v1", core.RegionGlobal, "https://docs.tokenfactory.nebius.com/quickstart", docs),
	"hyperbolic":  oa("Hyperbolic", "https://api.hyperbolic.ai/inference/v1", core.RegionGlobal, "https://hyperbolic.ai/docs/inference/quickstart", docs),
	"featherless": oa("Featherless AI", "https://api.featherless.ai/v1", core.RegionGlobal, "https://featherless.ai/docs/api-overview-and-common-options", docs),
	"friendliai":  with(oa("FriendliAI (serverless)", "https://api.friendli.ai/serverless/v1", core.RegionGlobal, "https://friendli.ai/docs/guides/openai-compatibility", docs), func(p *Preset) { p.Note = "专属端点: https://api.friendli.ai/dedicated/v1" }),
	"nscale":      oa("Nscale", "https://inference.api.nscale.com/v1", core.RegionGlobal, "https://docs.nscale.com/api-reference/inference/create-a-chat-completion", docs),
	"baseten":     oa("Baseten Model APIs", "https://inference.baseten.co/v1", core.RegionGlobal, "https://docs.baseten.co/development/model-apis/overview", docs),
	"ai21":        oa("AI21", "https://api.ai21.com/studio/v1", core.RegionGlobal, "https://docs.ai21.com/reference/jamba-1-6-api-ref", docs),
	"huggingface": with(oa("Hugging Face Inference Providers", "https://router.huggingface.co/v1", core.RegionGlobal, "https://huggingface.co/docs/inference-providers/index", docs), func(p *Preset) {
		p.Note = "模型名形如 org/model[:provider|:fastest|:cheapest]"
	}),
	"ovhcloud":          oa("OVHcloud AI Endpoints", "https://oai.endpoints.kepler.ai.cloud.ovh.net/v1", core.RegionGlobal, "https://docs.ovhcloud.com/en/guides/public-cloud/ai-machine-learning/ai-endpoints-function-calling", docs),
	"vercel_ai_gateway": oa("Vercel AI Gateway", "https://ai-gateway.vercel.sh/v1", core.RegionGlobal, "https://vercel.com/docs/ai-gateway/sdks-and-apis/openai-chat-completions", docs),
	"aiml":              oa("AI/ML API", "https://api.aimlapi.com/v1", core.RegionGlobal, "https://docs.aimlapi.com/quickstart/setting-up", docs),
	"cometapi":          oa("CometAPI", "https://api.cometapi.com/v1", core.RegionGlobal, "https://apidoc.cometapi.com/", docs),
	"venice":            oa("Venice AI", "https://api.venice.ai/api/v1", core.RegionGlobal, "https://docs.venice.ai/api-reference/api-spec", docs),
	"poe":               oa("Poe", "https://api.poe.com/v1", core.RegionGlobal, "https://creator.poe.com/docs/external-applications/openai-compatible-api", docs),
	"chutes":            oa("Chutes", "https://llm.chutes.ai/v1", core.RegionGlobal, "https://chutes.ai/agents", docs),
	"inception": with(oa("Inception Labs", "https://api.inceptionlabs.ai/v1", core.RegionGlobal, "https://docs.inceptionlabs.ai/get-started/get-started", docs), func(p *Preset) {
		p.ProbeModel = "mercury-3" // the model is validated before the key
	}),
	"morph":    oa("Morph", "https://api.morphllm.com/v1", core.RegionGlobal, "https://docs.morphllm.com/quickstart", docs),
	"wandb":    oa("W&B Inference (CoreWeave)", "https://api.inference.wandb.ai/v1", core.RegionGlobal, "https://docs.coreweave.com/inference/api-reference", docs),
	"crusoe":   oa("Crusoe", "https://api.inference.crusoecloud.com/v1", core.RegionGlobal, "https://docs.crusoe.ai/quickstart/getting-started-with-serverless-inference", docs),
	"parasail": oa("Parasail", "https://api.parasail.io/v1", core.RegionGlobal, "https://docs.parasail.io/parasail-docs/quickstart/serverless", docs),
	"tencent_tokenhub_intl": with(oa("Tencent Cloud TokenHub (Singapore)", "https://tokenhub-intl.tencentcloudmaas.com/v1", core.RegionGlobal, "https://www.tencentcloud.com/document/product/1300/80632", rendered), func(p *Preset) {
		p.Note = "国际站文档 (tencentcloudmaas.com 域名族): 另有广州 https://tokenhub.tencentcloudmaas.com/v1 与硅谷 https://tokenhub-us.tencentcloudmaas.tech/v1; LiteLLM 的 tencent/ 默认即本地址"
	}),
	"streamlake": with(oa("StreamLake Vanchin (international)", "https://vanchin.streamlake.ai/api/gateway/v1/endpoints", core.RegionGlobal, "https://www.streamlake.ai/document/DOC/mj9z6fh8lxn87i86jrp", docs), func(p *Preset) {
		p.Note = "与 LiteLLM 的 streamlake 同一地址; 国内站为 streamlake_cn"
	}),
	"byteplus": with(oa("BytePlus ModelArk (火山方舟国际站)", "https://ark.ap-southeast.bytepluses.com/api/v3", core.RegionGlobal, "https://docs.byteplus.com/en/docs/ModelArk/1298459", rendered), func(p *Preset) {
		p.Note = "Coding Plan 为另一地址 (…/api/coding/v3), 未核实"
	}),
	"zai":           oa("Z.ai (智谱国际)", "https://api.z.ai/api/paas/v4", core.RegionGlobal, "https://docs.z.ai/api-reference/introduction", docs),
	"moonshot_intl": oa("Moonshot AI (international)", "https://api.moonshot.ai/v1", core.RegionGlobal, "https://platform.kimi.ai/docs/guide/start-using-kimi-api", docs),
	"minimax_intl":  oa("MiniMax (international)", "https://api.minimax.io/v1", core.RegionGlobal, "https://platform.minimax.io/docs/api-reference/text-openai-api", docs),
	"aihubmix":      oa("AIHubMix", "https://aihubmix.com/v1", core.RegionGlobal, "https://docs.aihubmix.com/en/quick-start", docs),
	"upstage":       oa("Upstage", "https://api.upstage.ai/v1", core.RegionGlobal, "https://console.upstage.ai/docs/capabilities/chat", docs),
	"inference_net": oa("Inference.net", "https://api.inference.net/v1", core.RegionGlobal, "https://inference.net/docs/api/quickstart/", docs),
	// Added 2026-12-10 from the "需要自行填写 api_base" list and LiteLLM's openai_like list: the URL is on the Docs
	// page and tools/provider-probe got the invalid key rejected at that URL.
	"sambanova": with(oa("SambaNova Cloud", "https://api.sambanova.ai/v1", core.RegionGlobal, "https://docs.sambanova.ai/docs/en/get-started/api-keys-urls.md", docs), func(p *Preset) {
		p.ProbeModel = "MiniMax-M3.1-Flash" // an unknown model is answered 404 model_not_found before the key is checked
	}),
	"scaleway": with(oa("Scaleway Generative APIs", "https://api.scaleway.ai/v1", core.RegionGlobal, "https://github.com/scaleway/docs-content/blob/main/pages/generative-apis/quickstart.mdx", docs), func(p *Preset) {
		p.Note = "scaleway.com 的文档页对自动抓取返回 403, 地址读自 Scaleway 官方文档源码仓库; 非默认项目用 https://api.scaleway.ai/{project_id}/v1 (api_base)"
	}),
	"digitalocean": with(oa("DigitalOcean serverless inference", "https://inference.do-ai.run/v1", core.RegionGlobal, "https://docs.digitalocean.com/products/inference/how-to/si-endpoints/index.html.md", docs), func(p *Preset) {
		p.Note = "文档把地址写成 https://inference.do-ai.run 加路径 /v1/chat/completions; 鉴权只写了 model access key, 没有给出请求头写法 (探测以 Bearer 发送, 被拒)"
	}),
	"helicone": with(oa("Helicone AI Gateway", "https://ai-gateway.helicone.ai", core.RegionGlobal, "https://docs.helicone.ai/getting-started/quick-start", docs), func(p *Preset) {
		p.Note = "文档中的地址不带 /v1 (…/chat/completions)"
	}),
	"meta": with(oa("Meta Model API", "https://api.meta.ai/v1", core.RegionGlobal, "https://dev.meta.ai/docs/quickstart", docs), func(p *Preset) {
		p.Note = "旧的 Llama API 地址 api.llama.com/compat/v1 (LiteLLM 的 meta_llama) 在现行文档中已找不到, 未设预置"
	}),
	"edenai":         oa("Eden AI", "https://api.edenai.run/v3", core.RegionGlobal, "https://www.edenai.co/docs/v3/quickstart/first-llm-call.md", docs),
	"compactifai":    oa("CompactifAI (Multiverse Computing)", "https://api.compactif.ai/v1", core.RegionGlobal, "https://docs.compactif.ai/", docs),
	"clf_ai_gateway": oa("CLF AI Gateway", "https://api.clfaigateway.dev/v1", core.RegionGlobal, "https://clfaigateway.dev/docs", docs),
	"nadir": with(oa("Nadir", "https://api.getnadir.com/v1", core.RegionGlobal, "https://getnadir.com/docs/quickstart/", docs), func(p *Preset) {
		p.Note = "文档只给出 OpenAI SDK 写法 (api_key), 没有写明请求头"
	}),
	"perplexity_orchestrator": with(oa("Perplexity Orchestrator", "https://api.perplexity.ai/orchestrator/v1", core.RegionGlobal, "https://docs.perplexity.ai/docs/orchestrator/quickstart.md", docs), func(p *Preset) {
		p.Note = "同一把 Perplexity 密钥路由多家厂商的模型; 另有 /responses 与 Anthropic 形态 (https://api.perplexity.ai/orchestrator)"
	}),
	"assemblyai": with(oa("AssemblyAI LLM Gateway", "https://llm-gateway.assemblyai.com/v1", core.RegionGlobal, "https://www.assemblyai.com/docs/llm-gateway/quickstart", docs), func(p *Preset) {
		p.Note = "仅 LLM Gateway (OpenAI 兼容); 语音转写原生接口未做。欧盟: https://llm-gateway.eu.assemblyai.com/v1。文档的原始 HTTP 示例发送不带 Bearer 的 authorization 头, 同时写明兼容 OpenAI SDK"
	}),
	"sarvam": with(oa("Sarvam AI", "https://api.sarvam.ai/v1", core.RegionGlobal, "https://docs.sarvam.ai/api-reference/chat/chat-completions-v1", docs), func(p *Preset) {
		p.Note = "文档给出的是完整路径 …/v1/chat/completions (LiteLLM 记录的是 /v2); 也接受 api-subscription-key 请求头"
	}),
	"hostinger_router": oa("Hostinger AI Router", "https://router.hostinger.com/v1", core.RegionGlobal, "https://www.hostinger.com/support/what-is-hostinger-ai-router-and-how-to-get-started/", docs),
	"reka":             oa("Reka AI", "https://api.reka.ai/v1", core.RegionGlobal, "https://docs.reka.ai/overview", docs),
	"publicai": with(oa("Public AI", "https://api.publicai.co/v1", core.RegionGlobal, "https://platform.publicai.co/docs", docs), func(p *Preset) {
		p.Note = "文档给出的是完整路径, 并要求请求带 User-Agent (网关默认发送)"
	}),
	"synthetic": with(oa("Synthetic", "https://api.synthetic.new/openai/v1", core.RegionGlobal, "https://dev.synthetic.new/docs/api/overview", docs), func(p *Preset) {
		p.Note = "同一页的 curl 示例写作 https://api.synthetic.new/v1/chat/completions (不带 /openai), 与其 Base Url 说明不一致"
	}),
	"apertis": with(oa("Apertis (Stima)", "https://api.apertis.ai/v1", core.RegionGlobal, "https://docs.apertis.ai/getting-started/quick-start/", docs), func(p *Preset) {
		p.Note = "LiteLLM 记录的是旧域名 api.stima.tech (文档中已不出现)"
	}),
	"abliteration": oa("Abliteration.ai", "https://api.abliteration.ai/v1", core.RegionGlobal, "https://docs.abliteration.ai/quickstart", docs),
	"aiand":        oa("AI& (aiand)", "https://api.aiand.com/v1", core.RegionGlobal, "https://docs.aiand.com", docs),
	"darkbloom":    with(oa("Darkbloom", "https://api.darkbloom.dev/v1", core.RegionGlobal, "https://docs.darkbloom.dev/quickstart-consumer.md", docs), func(p *Preset) { p.Note = "其文档自称实验性研究原型, 不建议用于生产" }),
	"neosantara":   oa("Neosantara", "https://api.neosantara.xyz/v1", core.RegionGlobal, "https://docs.neosantara.xyz", docs),
	"resetdata":    oa("ResetData", "https://api.resetdata.ai/api/v1", core.RegionGlobal, "https://docs.resetdata.ai/get-started/quickstart/", docs),
	"empiriolabs":  oa("Empirio Labs", "https://api.empiriolabs.ai/v1", core.RegionGlobal, "https://docs.empiriolabs.ai/getting-started", docs),
	"coralbricks":  oa("Coral Bricks", "https://inference.coralbricks.ai/v1", core.RegionGlobal, "https://www.coralbricks.ai/docs/getting-started", docs),
	"cortecs":      oa("Cortecs", "https://api.cortecs.ai/v1", core.RegionGlobal, "https://docs.cortecs.ai/api/api-compatibility.md", docs),
	"scx_ai": with(oa("SCX.ai", "https://api.scx.ai/v1", core.RegionGlobal, "https://scx.ai", docs), func(p *Preset) {
		p.Note = "地址读自官网首页的代码示例 (只有 OpenAI SDK 写法); 其文档站打不开"
	}),
	"prism":         oa("Prism inference", "https://api.prisminference.com/v1", core.RegionGlobal, "https://docs.prisminference.com/quickstart", docs),
	"sail":          oa("Sail Research", "https://api.sailresearch.com/v1", core.RegionGlobal, "https://docs.sailresearch.com/", docs),
	"openinfer":     oa("OpenInfer Cloud", "https://api.openinfer.ai/v1", core.RegionGlobal, "https://console.openinfer.ai/docs/getting-started/overview", docs),
	"inferenceapis": with(oa("InferenceAPIs", "https://api.inferenceapis.com/v1", core.RegionGlobal, "https://inferenceapis.com/", docs), func(p *Preset) { p.Note = "地址读自官网首页的代码示例; 其文档站打不开" }),
	"refuseless":    oa("Refuseless", "https://api.refuseless.com/v1", core.RegionGlobal, "https://docs.refuseless.com/", docs),
	"kyma":          oa("Kyma API", "https://kymaapi.com/v1", core.RegionGlobal, "https://docs.kymaapi.com/introduction", docs),
	"wally":         oa("Wally (RunAnywhere)", "https://inference.runanywhere.ai/v1", core.RegionGlobal, "https://docs.runanywhere.ai/", docs),
	"lyceum":        oa("Lyceum", "https://api.lyceum.technology/openai/v1", core.RegionGlobal, "https://docs.lyceum.technology/docs/inference/serverless.md", docs),
	"nanogpt": with(oa("NanoGPT", "https://api.nano-gpt.com/api/v1", core.RegionGlobal, "https://docs.nano-gpt.com/quickstart", docs), func(p *Preset) {
		p.Note = "文档注明 api.nano-gpt.com 没有 IPv6 地址, 仅 IPv6 的客户端改用 https://nano-gpt.com/api/v1 (LiteLLM 记录的即后者)"
	}),
	"libertai": with(oa("LibertAI", "https://api.libertai.io/v1", core.RegionGlobal, "https://docs.libertai.io/quickstart.html", docs), func(p *Preset) {
		p.ProbeModel = "qwen3.6-35b-a3b" // an unknown model is answered 404 before the key is checked
	}),
	// Embedding / rerank specialists: OpenAI-compatible embeddings, their own rerank dialect.
	"jina_ai": with(oa("Jina AI", "https://api.jina.ai/v1", core.RegionGlobal, "https://api.jina.ai/openapi.json", docs), func(p *Preset) { p.Rerank, p.ProbeEndpoint = "jina", "embeddings" }),
	"voyage":  with(oa("Voyage AI", "https://api.voyageai.com/v1", core.RegionGlobal, "https://docs.voyageai.com/reference/reranker-api", docs), func(p *Preset) { p.Rerank, p.ProbeEndpoint = "voyage", "embeddings" }),
	// Native adapters (internal/provider/adapter_*.go).
	"cohere": with(oa("Cohere (v2 原生接口)", "https://api.cohere.com/v2", core.RegionGlobal, "https://docs.cohere.com/reference/chat", docs), func(p *Preset) {
		p.Adapter, p.Rerank = "cohere", "cohere"
	}),
	"cohere_compat": oa("Cohere (OpenAI 兼容接口)", "https://api.cohere.ai/compatibility/v1", core.RegionGlobal, "https://docs.cohere.com/docs/compatibility-api", rendered),
	"replicate": with(oa("Replicate", "https://api.replicate.com/v1", core.RegionGlobal, "https://api.replicate.com/openapi.json", docs), func(p *Preset) {
		p.Adapter = "replicate"
		p.Note = "model 为 owner/name (官方模型) 或 owner/name:version; 用量为估算值 (接口不返回 token 数)"
	}),
	"watsonx": with(Preset{Label: "IBM watsonx.ai", Format: core.FormatOpenAI, Region: core.RegionGlobal, Docs: "https://cloud.ibm.com/apidocs/watsonx-ai"}, func(p *Preset) {
		p.Adapter = "watsonx"
		p.Note = "api_base 为区域地址 (如 https://us-south.ml.cloud.ibm.com); api_key 为 IBM Cloud API Key (网关换取 IAM 令牌); project_id / space_id 写在 extra_body"
	}),
	"sagemaker": with(Preset{Label: "Amazon SageMaker (InvokeEndpoint)", Format: core.FormatOpenAI, Region: core.RegionGlobal, Docs: "https://docs.aws.amazon.com/sagemaker/latest/APIReference/API_runtime_InvokeEndpoint.html"}, func(p *Preset) {
		p.Adapter = "sagemaker"
		p.Note = "model 为端点名; aws_region_name + aws_access_key_id / aws_secret_access_key; 载荷默认为 Messages API (OpenAI chat 结构), extra_body.sagemaker_payload: tgi 改为 inputs / parameters"
	}),
	// Account-scoped OpenAI-compatible endpoints: the URL shape is documented, the host is the operator's.
	"cloudflare": with(Preset{Label: "Cloudflare Workers AI (OpenAI 兼容)", Format: core.FormatOpenAI, Region: core.RegionGlobal, Docs: "https://developers.cloudflare.com/workers-ai/configuration/open-ai-compatibility/"}, func(p *Preset) {
		p.Note = "api_base: https://api.cloudflare.com/client/v4/accounts/{account_id}/ai/v1"
	}),
	"snowflake": with(Preset{Label: "Snowflake Cortex (OpenAI 兼容)", Format: core.FormatOpenAI, Region: core.RegionGlobal, Docs: "https://docs.snowflake.com/en/user-guide/snowflake-cortex/open_ai_sdk"}, func(p *Preset) {
		p.Note = "api_base: https://<account-identifier>.snowflakecomputing.com/api/v2/cortex/v1"
	}),
	"databricks": with(Preset{Label: "Databricks (OpenAI 兼容)", Format: core.FormatOpenAI, Region: core.RegionGlobal, Docs: "https://docs.databricks.com/aws/en/machine-learning/model-serving/query-chat-models"}, func(p *Preset) {
		p.Note = "api_base: https://<workspace_host>/ai-gateway/mlflow/v1 (文档当前写法) 或 <workspace>/serving-endpoints"
	}),
	"azure_ai": with(Preset{Label: "Azure AI Foundry (OpenAI v1 路由)", Format: core.FormatOpenAI, Region: core.RegionGlobal, Docs: "https://learn.microsoft.com/en-us/azure/foundry/foundry-models/concepts/endpoints"}, func(p *Preset) {
		p.Note = "api_base: https://<resource>.services.ai.azure.com/openai/v1 (Bearer); 微软已将 /models 推理接口标为 Deprecated"
	}),
	// ---- 私有化 ----
	"lm_studio": with(oa("LM Studio", "http://127.0.0.1:1234/v1", core.RegionPrivate, "https://lmstudio.ai/docs/developer/openai-compat", docs), func(p *Preset) { p.Note = "文档写作 localhost:1234" }),
	"llamafile": with(oa("llamafile", "http://127.0.0.1:8080/v1", core.RegionPrivate, "https://docs.mozilla.ai/llamafile/getting-started/quickstart", docs), func(p *Preset) { p.Note = "文档写作 localhost:8080" }),
	"docker_model_runner": with(oa("Docker Model Runner", "http://127.0.0.1:12434/engines/v1", core.RegionPrivate, "https://docs.docker.com/ai/model-runner/api-reference/", docs), func(p *Preset) {
		p.Note = "文档写作 localhost:12434; 容器内为 http://model-runner.docker.internal/engines/v1"
	}),
	"llamacpp": {Label: "llama.cpp server", Format: core.FormatOpenAI, Region: core.RegionPrivate},
	"tei": with(Preset{Label: "Hugging Face TEI (text-embeddings-inference)", Format: core.FormatOpenAI, Region: core.RegionPrivate, Docs: "https://huggingface.github.io/text-embeddings-inference/openapi.json"}, func(p *Preset) {
		p.Rerank = "tei"
		p.Note = "api_base 为服务根地址: 向量走 /v1/embeddings (填 <地址>/v1 时) 或重排走 <地址>/rerank"
	}),
	"infinity": {Label: "Infinity (embeddings / rerank)", Format: core.FormatOpenAI, Region: core.RegionPrivate},
}

// builtinEvidence annotates the presets of preset.go: {docs page, how it was read (docs / rendered / "unverified"
// = not re-read)[, note[, rerank dialect]]}.
var builtinEvidence = map[string][]string{
	"deepseek":      {"https://api-docs.deepseek.com/", docs, "文档写作 https://api.deepseek.com (无 /v1); 本版本起预置按文档填写"},
	"dashscope":     {"https://help.aliyun.com/zh/model-studio/base-url", docs, "文档现推荐按业务空间分配的域名 {WorkspaceId}.cn-beijing.maas.aliyuncs.com, 原域名仍可用", "dashscope"},
	"zhipu":         {"https://docs.bigmodel.cn/cn/guide/develop/http/introduction", docs, "", "zhipu"},
	"moonshot":      {"https://platform.kimi.com/docs/guide/start-using-kimi-api", docs},
	"volcengine":    {"https://docs.volcengine.com/docs/82379/1298459", docs},
	"qianfan":       {"https://cloud.baidu.com/doc/qianfan-api/s/3m7of64lb", docs, "V1 接口 (access_token) 已于 2026-08-31 下线, 不提供适配", "qianfan"},
	"hunyuan":       {"https://cloud.tencent.com/document/product/1729/111007", rendered, "原生接口 (TC3 签名) 已被腾讯标为预下线, 不提供适配"},
	"minimax":       {"https://platform.minimax.cn/docs/api-reference/text-openai-api", docs, "文档现写作 api.minimax.cn (此前预置为 api.minimaxi.com, 可用 api_base 改回)"},
	"siliconflow":   {"https://docs.siliconflow.cn/cn/api-reference/chat-completions/chat-completions", docs, "", "siliconflow"},
	"stepfun":       {"https://platform.stepfun.com/docs/api-reference/chat/chat-completion-create", docs},
	"lingyi":        {"https://platform.lingyiwanwu.com/", "", "官方《平台服务调整公告》(2026-08-03): 2026-09-03 24:00 起停止 API 调用; 原地址 https://api.lingyiwanwu.com/v1 于 2026-12-10 探测返回 HTTP 410, 默认地址已移除"},
	"baichuan":      {"https://platform.baichuan-ai.com/docs-v2/api", rendered, "文档页给出的是完整路径 https://api.baichuan-ai.com/v1/chat/completions"},
	"spark":         {"https://www.xfyun.cn/doc/spark/HTTP调用文档.html", docs, "api_key 为控制台的 APIPassword"},
	"sensenova":     {"https://www.sensecore.cn/help/docs/model-as-a-service/nova/overview/compatible-mode", docs, "文档只列出 compatible-mode/v2 (此前预置为 v1, 可用 api_base 改回)"},
	"openai":        {"https://developers.openai.com/api/reference/resources/chat/subresources/completions/methods/create", docs},
	"anthropic":     {"https://docs.anthropic.com/en/api/messages", docs},
	"gemini":        {"https://ai.google.dev/gemini-api/docs/openai", docs},
	"openrouter":    {"https://openrouter.ai/docs/quickstart", docs},
	"xai":           {"https://docs.x.ai/docs/api-reference", docs},
	"mistral":       {"https://docs.mistral.ai/api/endpoint/chat", docs},
	"groq":          {"https://console.groq.com/docs/openai", docs},
	"ollama":        {"https://docs.ollama.com/api/openai-compatibility", docs, "文档写作 localhost:11434"},
	"gemini_native": {"https://ai.google.dev/api/generate-content", "unverified", "文档页未重新核对 (探测以无效密钥得到 API key not valid); 适配只在模拟上游上验证"},
	"xinference":    {"https://inference.readthedocs.io/en/latest/models/model_abilities/rerank.html", "", ""},
}

var moreAliases = map[string]string{
	"together_ai": "together", "togetherai": "together", "fireworks_ai": "fireworks", "nvidia": "nvidia_nim",
	"infinigence": "infini", "wuwenxinqiong": "infini", "qnaigc": "qiniu", "xfyun-maas": "xfyun_maas", "xingchen": "xfyun_maas",
	"modelarts": "huawei_maas", "huaweicloud": "huawei_maas", "lkeap": "tencent_lkeap",
	"dashscope-intl": "dashscope_intl", "bailian_intl": "dashscope_intl", "dashscope-native": "dashscope_native",
	"moark": "gitee_ai", "giteeai": "gitee_ai", "360": "qihoo360", "zhinao": "qihoo360", "ucloud": "modelverse",
	"302ai": "ai302", "302.ai": "ai302", "z.ai": "zai", "moonshot_ai": "moonshot_intl", "kimi_intl": "moonshot_intl",
	"jina": "jina_ai", "voyage_ai": "voyage", "voyageai": "voyage", "cohere_chat": "cohere",
	"hf": "huggingface", "hugging_face": "huggingface", "ovh": "ovhcloud", "vercel": "vercel_ai_gateway",
	"aimlapi": "aiml", "comet": "cometapi", "veniceai": "venice", "inception_labs": "inception",
	"wandb_inference": "wandb", "lmstudio": "lm_studio", "lm-studio": "lm_studio", "docker": "docker_model_runner",
	"llama.cpp": "llamacpp", "llama_cpp": "llamacpp", "workers_ai": "cloudflare", "cloudflare_workers_ai": "cloudflare",
	"azure_foundry": "azure_ai", "foundry": "azure_ai", "ibm": "watsonx", "watsonx_ai": "watsonx",
	"sagemaker_chat": "sagemaker", "aws_sagemaker": "sagemaker", "text-embeddings-inference": "tei",
}
