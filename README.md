# stllm — 面向中国企业的 LLM 网关

一个二进制文件，统一接入国内外大模型与私有化模型：OpenAI / Anthropic 双协议入口、负载均衡与故障回退、虚拟密钥与预算、人民币计费、敏感信息脱敏、审计与告警。对标 LiteLLM Proxy 的核心能力，针对国内企业的私有化交付、合规与运维习惯重新实现（Go，纯静态编译，无 CGO）。

## 解决什么问题

| 痛点 | stllm 的做法 |
|---|---|
| 每个业务各自对接多家模型厂商，密钥散落在代码里 | 厂商密钥只存在网关；业务使用可随时吊销、限额、限模型的虚拟密钥 |
| 厂商限流、故障、欠费导致线上不可用 | 同组多账号负载均衡、自动重试、熔断冷却、跨模型回退、上下文超长回退 |
| 用量和费用说不清，无法按部门分摊 | 每次调用按人民币计费入库，按密钥 / 团队 / 用户 / 模型 / 天汇总，预算到阈值告警、超限拦截 |
| 手机号、身份证、密钥被员工发给外部模型 | 请求进入模型前做 PII 脱敏或拦截、敏感词过滤，可对接企业自有内容安全服务 |
| 数据不出境要求 | 部署按 境内 / 境外 / 私有 标记，可全局或按密钥、团队禁止路由到境外 |
| 存量应用用的是 OpenAI SDK 或 Claude Code | 两种协议都原生支持并可互转：OpenAI SDK 调 Claude，Claude Code 调通义 / DeepSeek / 本地模型 |
| 内网、信创环境难部署 | 单文件静态二进制，默认 SQLite 零依赖；可选 PostgreSQL / MySQL + Redis 做多副本；支持国密 SM3 / SM4 |

## 功能一览

**统一接口**
- OpenAI 兼容：`/v1/chat/completions`（流式与非流式）、`/v1/completions`、`/v1/embeddings`、`/v1/images/generations`、`/v1/rerank`、`/v1/audio/speech`、`/v1/audio/transcriptions`、`/v1/models`
- Anthropic 兼容：`/v1/messages`（流式与非流式）、`/v1/messages/count_tokens`（估算值）
- Azure OpenAI SDK 路径：`/openai/deployments/{model}/chat/completions`
- Google（Gemini API）原生接口：`/v1beta/models/{model}:generateContent`、`:streamGenerateContent`、`:countTokens`、`:embedContent`、`:batchEmbedContents`，Google 官方 SDK 把网关当作 base URL 即可，模型可以由任何格式的部署提供，见"Google 原生客户端接口"
- OpenAI Realtime API：`/v1/realtime`（WebSocket 代理）、`/v1/realtime/client_secrets`、`/v1/realtime/calls`（WebRTC），以及翻译会话 `/v1/realtime/translations`、`/v1/realtime/translations/client_secrets`、`/v1/realtime/translations/calls`（按音频时长计费），见"Realtime API"
- 两种协议双向转换：文本、图片、工具调用、思考内容（`reasoning_content` ⇄ `thinking`）、用量
- 内置厂商预置：DeepSeek、阿里云百炼（通义）、智谱、月之暗面、火山方舟（豆包）、百度千帆、腾讯混元、MiniMax、硅基流动、阶跃星辰、百川、讯飞星火、商汤；OpenAI、Anthropic、Azure、Gemini、OpenRouter、xAI、Mistral、Groq；Ollama、vLLM、Xinference 及任意 OpenAI / Anthropic 兼容服务；原生协议的 Gemini（`gemini_native`）、Vertex AI（`vertex_ai`）、AWS Bedrock（`bedrock`），见下节
- **151 个厂商预置**（134 个带默认地址：127 个经无效密钥探测确认端点存在且协议相符，7 个只有官方文档为证；默认地址逐个取自各厂商官方文档，证据等级与探测结果见“厂商矩阵”），LiteLLM 的 249 个厂商名逐个有去向（122 个直接解析到预置，`model: together_ai/…` 这类写法无需改动），5 个非 OpenAI 兼容厂商的原生适配（Cohere v2、阿里云百炼 DashScope 原生接口、IBM watsonx.ai、Replicate、Amazon SageMaker），以及**重排归一化**：`/v1/rerank`、`/v2/rerank`、`/rerank` 接受 Cohere 形态的请求，网关按厂商方言（Cohere v2、Jina、Voyage、硅基流动、阿里云 text-rerank、百度千帆、Together、智谱、TEI，其余按 Cohere / Jina 形态原样转发）改写并把响应统一为 Cohere 形态，见“更多厂商”

**原生云厂商适配（Gemini / Vertex AI / Bedrock）**
- 在 OpenAI 兼容、Azure、Anthropic 之外新增两种上游协议（`format: gemini`、`format: bedrock`），以及 Claude 在 Vertex AI / Bedrock 上的两种 Anthropic 变体。**全部只在模拟上游上验证过，未对真实的 Google / AWS 服务验证**，见"已知限制"
- **Gemini 原生**（`gemini_native/<模型>`，API Key 走 `x-goog-api-key`）：`generateContent` / `streamGenerateContent?alt=sse`、向量 `batchEmbedContents`；`/v1/messages/count_tokens` 对 Gemini 模型调用上游 `countTokens` 取得精确值（其他模型仍为估算）。原有的 `gemini/` 预置不变，仍走 Google 的 OpenAI 兼容端点
- **Vertex AI**（`vertex_ai/<Gemini 模型>`；`vertex_ai/claude-*` 走 `rawPredict` / `streamRawPredict`，请求体带 `anthropic_version: vertex-2023-10-16`、不带 `model`）：服务账号密钥（RS256 JWT 换取访问令牌；令牌按凭据缓存、到期前 5 分钟后台刷新、并发请求合并为一次获取、令牌被提前吊销时自动重取并重试一次）；配置文件中的部署还可以使用网关进程自身的身份（`GOOGLE_APPLICATION_CREDENTIALS` 或 GCE / GKE 元数据服务）；区域端点与 `global` 端点；向量模型走 `:predict`
- **AWS Bedrock**（`bedrock/<模型 id 或 ARN>`）：Converse / ConverseStream（流式为 AWS event-stream 二进制帧，逐帧校验前导与整帧两级 CRC32，帧内异常事件按类型分类）；`bedrock/invoke/<Claude 模型>` 走 InvokeModel / InvokeModelWithResponseStream（`anthropic_version: bedrock-2023-05-31`，Anthropic 协议无损透传）；`mode: embedding` 的 Titan / Cohere 向量模型；鉴权为 SigV4（长期或临时凭证，可来自部署参数或——仅限配置文件中的部署——`AWS_*` 环境变量）或 Bedrock API Key（Bearer）；支持跨区域推理配置前缀（`us.` / `eu.` / `apac.` / `global.`）与 ARN（路径中按一个分段做百分号编码）
- 转换范围（均以 OpenAI Chat 为中间格式，Anthropic 客户端经既有的 Anthropic ⇄ OpenAI 转换到达）：系统提示词、多模态内容（图片 / 音频 / 文件，`data:` URL 内联，其他 URL 交给上游拉取；Bedrock 仅支持内联）、工具声明与调用（JSON Schema 自动裁剪为 Gemini 接受的子集；Gemini 3 的 thought signature 与接口签发的调用 id 编码在工具调用 id 里随客户端原样往返）、`tool_choice`、`response_format`（Gemini：`responseMimeType` / `responseSchema`；Bedrock：以工具调用实现 `json_schema`）、`reasoning_effort` / `thinking` ⇄ `thinkingConfig`（Gemini）或 `additionalModelRequestFields`（Bedrock），思考内容 ⇄ `reasoning_content` / `thinking`，安全设置 / 缓存内容 / guardrailConfig 等厂商字段透传，结束原因（SAFETY / RECITATION / guardrail_intervened → `content_filter`），用量（含缓存命中与思考 token）
- 与现有协议走同一条流水线：鉴权、护栏、缓存、路由重试 / 熔断 / 回退（可与 OpenAI、Anthropic 格式的部署混在同一个模型组里）、用量、计费、调用日志、`/v1/responses` 桥接、`/v1/messages` 客户端、`/v1/embeddings`、健康探测；Google（`google.rpc.Status`，含 `RetryInfo` 退避时间、`API_KEY_INVALID`）与 AWS（`x-amzn-ErrorType`）的错误按鉴权失败 / 限流 / 上下文超长 / 超时等归类
- 凭据安全：通过管理接口添加的模型，其 `vertex_credentials`、`aws_access_key_id`、`aws_secret_access_key`、`aws_session_token` 与 `api_key` 一样加密落库，任何接口都不返回；这类模型必须自带凭据，不能使用网关进程自身的云身份；`os.environ/` 引用仅主密钥可用

**更多厂商：预置、原生适配与重排归一化**
- 预置（`model: <预置名>/<模型>`）只是“默认地址 + 线路格式 + 区域”的简写；任何 OpenAI / Anthropic 兼容服务都可以用 `custom/…`、`custom_anthropic/…` 加 `api_base` 接入。默认地址的规则：**必须能在该厂商自己的文档页上读到这个地址**（2026-12-10 逐个抓取，出处见“厂商矩阵”一节的链接），本轮新增的预置还必须在该地址上探测到鉴权错误；做不到的不设默认值，列在“需要自行填写 api_base 的厂商”。`GET /providers` 返回同一份数据（线路格式、可转发的接口、重排方言、文档出处、证据等级 `evidence`：`probed` / `docs` / `unverified`）
- 本版本按文档调整了三个既有预置的默认地址：`deepseek` 改为 `https://api.deepseek.com`（文档不带 `/v1`）、`minimax` 改为 `https://api.minimax.cn/v1`（原 `api.minimaxi.com`）、`sensenova` 改为 `…/compatible-mode/v2`（原 `v1`）；需要旧地址时用 `api_base` 指定
- **原生适配**（部署的 format 仍是 `openai`，网关内部流水线不变——鉴权、护栏、缓存、路由重试 / 熔断 / 回退、用量、计费、`/v1/messages` 与 `/v1/responses` 桥接都照常工作——由上游客户端层按厂商协议改写请求、换取凭据并把响应 / 流转换回来；适配不支持的接口在本地以 400 拒绝，不会把 OpenAI 形态的请求发给不认识它的厂商）：
  - **Cohere v2**（`cohere/<模型>`）：`/v2/chat`（工具调用、`tool_plan`、思考内容、`response_format`、SSE 流；用量取 `billed_units`，即 Cohere 实际计费的数量）、`/v2/embed`、`/v2/rerank`。只要 OpenAI 兼容时可用 `cohere_compat/`
  - **阿里云百炼 DashScope 原生接口**（`dashscope_native/<模型>`）：`text-generation`（SSE，`incremental_output`）、含图片 / 音频 / 视频内容时自动改走 `multimodal-generation`、`text-embedding`、`text-rerank`；`enable_search`、`enable_thinking`、`search_options`、`translation_options`、`ocr_options` 等百炼专有参数原样放进 `parameters`。用于兼容模式没有的能力（按其文档：`gte-rerank-v2` / `qwen3-vl-rerank` 重排、稀疏 / 多模态向量、OCR 的 `processed_text` 等）。普通 `dashscope/` 预置不变，仍走兼容模式；它的重排请求同样走原生 text-rerank 接口
  - **IBM watsonx.ai**（`watsonx/<model_id>`，`api_base` 为区域地址）：`api_key` 填 IBM Cloud API Key，网关向 IAM 换取访问令牌（按密钥缓存、到期前 5 分钟刷新、并发合并为一次换取、被拒后丢弃重取）；`/ml/v1/text/chat`、`chat_stream`、`text/embeddings`；`project_id` / `space_id` 写在部署的 `extra_body`
  - **Replicate**（`replicate/<owner>/<name>[:version]`）：创建 prediction（`Prefer: wait`）并轮询到结束；轮询地址由 prediction id 与部署自己的 `api_base` 拼出，**不跟随响应里的 URL**（厂商密钥不会被带到响应指定的主机）；流式请求在 prediction 完成后一次性回放
  - **Amazon SageMaker**（`sagemaker/<端点名>`）：SigV4 签名的 InvokeEndpoint；载荷默认是 Messages API（OpenAI chat 结构，TGI / LMI / JumpStart 对话容器），部署的 `extra_body.sagemaker_payload: tgi` 改为 `inputs` / `parameters`；`sagemaker_inference_component` 等路由请求头同样只取自部署配置（请求体里的同名字段被忽略）
- **重排归一化**：请求按 Cohere 形态书写（`query`、`documents`（字符串或对象；对象取 `rank_fields` 指定的字段，否则取 `text`）、`top_n`、`return_documents`）。网关只把各厂商文档里有的字段发出去（多数厂商拒绝未知字段），把 `top_n` 改名（Voyage：`top_k`）、套上信封（阿里云：`input` / `parameters`；TEI：`texts`），再把各家响应（`results` / `data` / `output.results` / 裸数组，分数字段 `relevance_score` / `score`）统一为 `{"id","object":"rerank","model","results":[{"index","relevance_score","document":{"text"}}],"meta":{…},"usage":{…}}`：按分数降序、按 `top_n` 截断、校验 `index` 不越界、`return_documents` 时由网关自己附上原文（Cohere v2 从不返回文档，Jina 默认返回——调用方看到的行为一致）。用量：厂商报告的 token 数（没有则估算并标记）与检索次数（Cohere 的 `search_units`）
- **按次 / 按时长计价**（在既有的按 token、按请求、按图之外，全部可叠加）：`model_info.cost_per_1k_search_units`（每 1000 次检索；LiteLLM 的 `input_cost_per_query` 也接受，按美元）、`audio_input_cost_per_second` / `audio_output_cost_per_second`（LiteLLM：`input_cost_per_second` / `output_cost_per_second`）。按检索次数计价而厂商没有报告次数时，按每 100 篇文档 1 次计。费用明细相应多出 `search_cost`、`duration_cost`

**厂商直通路由（pass-through）**
- `/gemini/…`、`/vertex_ai/…`（或 `/vertex-ai/…`）、`/bedrock/…`、`/anthropic/…`、`/openai/…`（或 `/openai_passthrough/…`）、`/azure/…`：客户端继续使用厂商自己的 SDK，把网关地址作为 base URL、把网关虚拟密钥作为凭据（`x-goog-api-key` / `?key=`、`x-api-key`、`api-key`、Bearer，或 AWS SDK 签名里的 Access Key Id；也可以用 `x-stllm-api-key` 请求头）
- 网关从厂商路径或请求体中取出模型名（可以是网关的模型名，也可以是厂商自己的模型 id），按与自有接口相同的规则做模型权限、预算、限流、数据驻留与输入护栏检查，经路由器选出该厂商的一个部署（含重试与熔断；不做跨模型回退），换成该部署的厂商凭据后转发，响应原样回传，并从厂商格式的响应（含 SSE 与 AWS event-stream 流）中提取用量写入调用日志（`endpoint` 为 `passthrough:<厂商>`，LiteLLM 视图中 `call_type` 为 `pass_through_endpoint`，可按客户端看到的响应 ID 查询）
- 永不转发客户端出示的网关密钥（请求头与查询参数都会剥离）；上游主机始终取自部署配置，客户端路径经校验后拼接（拒绝任何形式的 `..`、控制字符与二次编码）；Vertex AI 与 Bedrock 只开放模型调用路径，且 Vertex 路径中的 project / location 一律改写为部署自身的值
- 不带模型名的请求（文件、批处理、缓存内容、模型列表等账号级资源）默认仅限主密钥与管理员密钥：这类请求操作的是部署背后**整个厂商账号**的资源，网关无法分辨某个文件或批处理属于哪个调用方，放开后凡被允许的密钥都能列出、读取、删除彼此的资源。`general.passthrough_account_resources` 可以放宽：`granted` = 另外允许密钥自身 `metadata.allowed_passthrough_routes`（LiteLLM 的字段名；密钥未设置时取其团队的）列出的网关路径前缀（按整段路径匹配，如 `/openai/v1/files`）；`any` = 任何对该厂商至少一个模型组有权限的密钥（LiteLLM 的行为），只适用于"一个厂商账号只服务一个租户"的部署

**Google 原生客户端接口**
- 网关根路径上的 Gemini API：`POST /v1beta/models/{model}:generateContent`、`:streamGenerateContent`、`:countTokens`、`:embedContent`、`:batchEmbedContents`，`GET /v1beta/models[/{model}]`，以及同样的 `/v1/models/...` 路径。`google-genai` 等官方 SDK 把网关地址设为 base URL、把网关虚拟密钥设为 `api_key` 即可使用；`{model}` 是网关的模型名（可含 `/`）
- 与 `/gemini/...` 直通路由不同，这是网关的一种完整客户端格式：请求走与 `/v1/chat/completions` 相同的流水线（鉴权、模型权限、预算、输入 / 输出护栏、限流、路由重试 / 熔断 / 回退、用量、计费、调用日志，`endpoint` 为 `generate_content`），模型可以由**任何格式**的部署提供：
  - Gemini 上游（`gemini_native/`、`vertex_ai/` 的 Gemini 模型）：请求体原样转发（只替换路径中的模型名、应用护栏脱敏），响应原样回传
  - 其他上游（OpenAI 兼容、Azure、Anthropic、Bedrock）：Gemini 请求 → OpenAI Chat 中间格式 → 上游格式，响应再转回 `GenerateContentResponse` / 流式分块。覆盖 `systemInstruction`、多轮 `contents`、`inlineData`（图片 / wav、mp3 音频 / 文件）、`functionDeclarations`（Gemini Schema 的大写类型与 `nullable` 转为 JSON Schema）与 `toolConfig`、`functionCall` / `functionResponse`（有调用 id 时按 id 配对，否则按函数名顺序配对）、`generationConfig`（`maxOutputTokens`、`temperature`、`topP`、`topK`、`stopSequences`、`candidateCount`、`seed`、惩罚项、`responseMimeType` / `responseSchema`、`thinkingConfig` → `reasoning_effort`）、思考内容（仅当请求 `includeThoughts` 时以 `thought` part 返回）、`usageMetadata`（含 `thoughtsTokenCount`、`cachedContentTokenCount`）、`finishReason`（`length` → `MAX_TOKENS`，`content_filter` → `SAFETY`）
- 流式响应两种分帧：`?alt=sse`（Google SDK 的用法）或 `Accept: text/event-stream` 返回 SSE（每块一个 `data:`，没有 `[DONE]`）；否则返回一个逐元素流出的 JSON 数组（Google API 的行为）。LiteLLM 对该路径一律返回 SSE，需要这一行为时设 `general.google_native_stream_default: sse`
- 凭据：`x-goog-api-key`、`Authorization: Bearer` 或 `?key=`。**不建议使用 `?key=`**：URL 中的密钥会留在网关前面每一层代理 / 负载均衡的访问日志里。网关自身不记录、不追踪、不转发这些路由的查询串（网关没有逐请求的访问日志；调用日志与 OpenTelemetry span 都不含 URL）
- 错误使用 Google 的格式（`{"error":{"code","message","status"}}`，如 401 `UNAUTHENTICATED`、429 `RESOURCE_EXHAUSTED`）；Gemini 上游自身的错误文档在路由器放弃后原样回传
- `countTokens`：模型组里有 Gemini 部署时调用上游的 `countTokens`，否则返回网关的估算值；不计费、不写调用日志。`embedContent` / `batchEmbedContents` 走向量流水线（OpenAI 向量格式为中间格式）
- 不做转换、非 Gemini 上游时以 400 拒绝（而不是悄悄丢弃）：`cachedContent`、Gemini 内置工具（`googleSearch`、`codeExecution`、`urlContext`）、非图片的 `fileData` 引用。`safetySettings` 对非 Gemini 上游被忽略。这些路由不使用响应缓存

**Realtime API**
- `GET /v1/realtime?model=<模型>`（另有 `/realtime`、`/openai/v1/realtime`）：WebSocket 代理。网关终结客户端的 WebSocket，再向上游（OpenAI 格式或 Azure OpenAI 的部署）发起自己的 WebSocket，逐条消息双向转发。RFC 6455 由标准库实现（`internal/ws`，无第三方依赖）：握手校验、子协议协商、分片重组、掩码方向检查（客户端帧必须掩码、服务端帧不得掩码）、ping / pong、关闭握手与关闭码透传、文本消息的 UTF-8 校验（1007）、消息大小上限（`realtime.max_message_kb`，超出以 1009 关闭）、不支持任何扩展（不协商 permessage-deflate）
- 升级前走完整流水线：鉴权、模型权限、预算、限流（**一个会话计一次请求，并在存续期间占用一个并发名额**）、会话总数上限（`realtime.max_sessions`）、`Origin` 检查（浏览器来源须在 `server.cors_origins` 中或与网关同源），再由路由器拨号上游（失败时像普通请求一样重试其他部署 / 触发熔断）。升级前的失败以普通 HTTP 状态码返回
- 计量：每个 `response.done` 事件写一条调用日志（文本 / 音频 / 缓存 token、费用与费用明细，按上游响应 id `resp_…` 可查），并即时计入密钥 / 团队 / 用户预算；会话本身另有一条日志（token 与费用为 0，记录时长、结束原因与汇总），各响应行通过 `session_id` 指向它。音频 token 可单独定价（`model_info.audio_input_cost_per_mtok` / `audio_output_cost_per_mtok` / `audio_cache_read_cost_per_mtok`，或 LiteLLM 的 `input_cost_per_audio_token` 等），未配置时按文本价
- 会话期间的管控：每条计费响应之后、以及每隔 `realtime.budget_check_interval`（默认 30 秒）重新校验密钥（吊销 / 禁用 / 过期 / 删除）与预算；不通过时先发一条 `error` 事件说明原因，再以关闭码 **1008** 断开。空闲超时（`idle_timeout`）、最长会话时长（`max_session_duration`）、停机时均以 1001 关闭；对端停止读取超过 `write_timeout` 时断开（背压不会无限占用会话）
- 输入护栏：检查客户端发送的文本——`conversation.item.create` 的文本 part 与函数调用输出、`session.update` / `response.create` 的 `instructions`。拦截型护栏丢弃该事件并回一条 `error` 事件（会话继续），脱敏型护栏改写后转发。**不检查**：音频（`input_audio_buffer.append`、音频 part）、图片、函数调用参数、模型的任何输出（输出护栏不适用于 Realtime）
- **工具权限（`tool_permission`）在 WebSocket 会话上生效**（此前受该护栏约束的调用方一律被拒绝建立会话）。护栏集合与 HTTP 请求相同（密钥、团队、默认护栏与护栏策略）：
  - 客户端事件在转发上游**之前**判定：`session.update` / `response.create` 声明的工具与强制的 `tool_choice`（含 `type: mcp`），以及客户端自行构造的函数调用条目（`conversation.item.create`、`response.create` 的 `input`）。`on_disallowed_action: block` 丢弃该事件并回一条 `error` 事件（`content_policy_violation`，文案与 HTTP 相同的 `Violated guardrail policy: …`），会话继续；`rewrite` 去掉被拒绝的工具后转发，并回一条 `guardrail_tool_removed` 提示。签发临时令牌时（`client_secrets` / `sessions`）提交的会话配置按同样规则判定
  - 上游事件在交给客户端**之前**判定（响应阶段规则，含 `allowed_param_patterns`）：只按名称就能判定时在 `response.output_item.added` 即判定；需要看参数（或名称尚未出现）时暂扣该条目的事件，直到 `response.function_call_arguments.done` / 条目完成后再放行或丢弃，之后该条目的每次出现（`output_item.done`、`conversation.item.done`、`response.done`）都重新判定。被拒绝的调用：其事件全部扣下，客户端收到 `error` 事件，网关向上游发送 `response.cancel`（仅 block）与 `conversation.item.delete`；`response.done` 去掉被拒绝的条目后转发，用量照常计费
  - **失败关闭**：受工具护栏约束的会话中，无法解析的帧（非 JSON、顶层 `type` 缺失 / 重复 / 非字符串、被检查事件中任意层级的重复键、嵌套超过 64 层、`tools` 不是对象数组、客户端的二进制帧）一律丢弃并回 `error`；判定前先做完整的 JSON 解码，`"\u0074ype"` 这类转义写法不能绕过
  - 上限：每会话暂扣 2 MiB / 2048 个事件，每个调用 1 MiB + 64 KiB，超出即拒绝该调用；同时跟踪至多 128 个调用。不受工具护栏约束的会话只多一次空指针判断（0 分配）
  - **WebRTC 通话仍然拒绝**（403）：事件在客户端与上游之间直连，网关看不到工具声明与调用。由厂商在服务端执行的工具（MCP、托管工具）在其条目到达网关时已经执行完毕，响应阶段只能扣下结果，应在声明阶段禁止
- 凭据：`Authorization` / `api-key` 请求头；浏览器无法给 WebSocket 设请求头，可把密钥放进子协议列表 `["realtime", "openai-insecure-api-key.<密钥>"]`（OpenAI 的约定）。网关只会选中 `realtime`，从不回显、记录或向上游转发携带凭据的那一项
- 临时会话令牌（浏览器 / 终端设备不应持有网关密钥）：后端用网关密钥调用 `POST /v1/realtime/client_secrets`（旧版 `POST /v1/realtime/sessions`、`/transcription_sessions` 同理），把返回的令牌交给浏览器。安全模型：
  - 上游用部署的长期密钥签发真正的临时密钥；长期密钥从不离开网关
  - 客户端拿到的**也不是**上游的临时密钥，而是网关令牌 `ek_stllm_…`：用网关 `secret_key` 做 AEAD 封装的 {上游临时密钥、签发密钥的哈希、模型、部署、过期时间}。若直接下发上游的临时密钥，持有者可以绕过网关直连上游——不计量、不受预算约束、无法吊销（LiteLLM 也是封装后下发）
  - 令牌只能在本网关使用（`/v1/realtime/calls` 与 WebSocket 路由），只能用于签发时的模型与部署，到期失效（取上游的过期时间，最长 2 小时），且每次使用都会按当前状态重新校验签发它的密钥（禁用 / 过期 / 删除 / IP 白名单 / 团队与用户状态）及其预算；令牌不能当作普通密钥调用其他接口，也不能再签发令牌
- WebRTC：`POST /v1/realtime/calls` 中转 SDP offer / answer（凭据为上述令牌 + `application/sdp`，或网关密钥 + `multipart/form-data` 的 `sdp` 与 `session`）。媒体流在客户端与上游之间直连、不经过网关，因此网关在中转成功后以观察者身份加入该通话在上游的事件通道（`?call_id=…`，使用部署密钥）来计量：按响应计费，密钥被吊销或预算耗尽时调用上游的 hangup 挂断通话。**网关无法观察的通话会被挂断并以 503 拒绝**（`realtime.meter_webrtc_calls: false` 可改为不计量直接放行）。`POST /v1/realtime/calls/{id}/hangup` 供通话的创建者或管理员挂断。通话不经过输入护栏（客户端事件不经过网关）
- 端点能力：`model_info.mode: realtime` 的部署只服务 Realtime 路由；未声明 mode 的 OpenAI / Azure 格式部署也可用于 Realtime（由上游决定模型是否支持）
- **翻译会话**（OpenAI `gpt-realtime-translate`；路径与 LiteLLM 一致）：`GET /v1/realtime/translations?model=…`（WebSocket）、`POST /v1/realtime/translations/client_secrets`、`POST /v1/realtime/translations/calls`（WebRTC，仅接受会话令牌）。与其他 Realtime 会话走同一套处理代码——鉴权、模型权限、预算、限流、会话上限、Origin 检查、路由重试、封装后的会话令牌、定期复查密钥与预算、停机关闭完全相同——只有三处不同：上游路径为 `/realtime/translations…`；**令牌按会话类型绑定**（翻译令牌不能用于 `/v1/realtime` 与 `/v1/realtime/calls`，反之亦然，401）；**计量**：该协议没有用量事件（模型按音频时长计价），网关自己计量——WebSocket 会话按客户端在 `session.input_audio_buffer.append` 中发送的音频字节数（24 kHz PCM16 单声道，48000 字节 / 秒）与 `session.output_audio.delta` 的字节数，每累计 15 秒输入音频以及会话结束时各写一条调用日志（`route_info` 为 `realtime=translation;input_seconds=…;output_seconds=…`，费用明细 `duration_cost`），即时计入预算，预算耗尽时与其他会话一样先发 `error` 事件再以 1008 断开；WebRTC 通话按通话时长（不低于上游 `elapsed_ms` 报告的模型时间）计量，输出音频对观察者不可见、不计费

**对象类接口与补充端点（视频、向量库、微调、Assistants、容器、审核、OCR、搜索）**
- **视频**：`POST /v1/videos`（JSON 或 multipart，`input_reference` 文件流式转发）、`GET /v1/videos`、`GET|DELETE /v1/videos/{id}`、`GET /v1/videos/{id}/content`（流式下载，支持 `variant` 与 `Range`）、`POST /v1/videos/{id}/remix`、`POST /v1/videos/edits`、`POST /v1/videos/extensions`。创建走完整的模型调用流程（模型权限、预算、标签、提示词护栏、限流、路由重试与回退）；任务对象写入归属索引，后续调用固定到持有任务的部署。**计费在任务完成时进行，且只计一次**（请求号 `video-<id>`）：`时长 × 单价 + video_cost_per_video + cost_per_request`，单价取 `video_cost_per_second_by_size`（先按 `1280x720` 这样的尺寸，再按 `720p` 这样的分辨率档）、`video_cost_per_second`（LiteLLM 的 `output_cost_per_video_per_second`）、视频模型上的 `output_cost_per_second`；时长取完成后任务对象的 `seconds`，上游不回显时取请求值。失败的任务不计费。与 LiteLLM 的差别：LiteLLM 在提交时计费
- **向量库**：`/v1/vector_stores` 的创建 / 列表 / 查询 / 修改 / 删除、`/search`、`/files`（添加、列表、查询、改属性、移除、内容）、`/file_batches`（创建、查询、取消、列出文件）。向量库只能挂载调用方自己上传、且与向量库在同一部署上的文件；检索词经输入护栏，**检索结果经输出护栏后才返回**（命中拦截规则返回 400 且该次检索照常计费，命中脱敏规则则改写结果）；每次检索记一个检索单位，按 `cost_per_1k_search_units` 计价
- **微调**：`/v1/fine_tuning/jobs` 的创建 / 列表 / 查询 / 取消 / 暂停 / 恢复 / events / checkpoints。任务建在训练文件所在的部署上（训练文件、验证文件必须是调用方通过网关上传的），`model` 是网关模型名，须由同一厂商账号提供且调用方有权使用；成功后按 `trained_tokens × training_cost_per_mtok` 计一次费（请求号 `ftjob-<id>`）。**微调产出的模型不会自动开放**：管理员用 `POST /fine_tuning/jobs/{id}/register`（或控制台“任务与对象”页）把它注册为模型，访问范围仍由模型列表 / 模型访问组控制
- **Assistants API**（OpenAI 已宣布弃用、建议迁移到 Responses API；因 LiteLLM 仍代理、存量应用仍在使用而提供）：`/v1/assistants`、`/v1/threads`、`/v1/threads/{id}/messages`、`/v1/threads/{id}/runs`（轮询或流式、`submit_tool_outputs`、run steps、取消）、`/v1/threads/runs`。助手的 `model` 是网关模型名（创建、修改、每次 run 都做模型权限检查，run 可覆盖模型）；指令与消息内容经输入护栏；run 结束时按 run 对象或流式终止事件里的 `usage` 计一次费（请求号 `run-<id>`）。支持 OpenAI 格式与 Azure（`/openai/assistants?api-version=`）上游，后者仅在模拟上游上测试过
- **容器**：`/v1/containers` 的创建 / 列表 / 查询 / 删除，容器文件的上传（流式）/ 引用 / 列表 / 查询 / 删除 / 内容下载（流式）。不对容器时长计费
- **租户隔离**：以上对象都保存在上游厂商账号里，网关用归属索引（数据库表 `stllm_objects`）记录创建者与所在部署——密钥有团队时按团队、否则按密钥隔离，主密钥可见全部；别人的对象 ID 与不存在的 ID 返回同样的“not found”，且不会访问上游；请求体中引用的其它对象（`file_ids`、`training_file`、`assistant_id`、`tool_resources` 里的 `vector_store_ids`、消息附件的 `file_id`，以及 `/v1/responses` 的 `file_search` / `code_interpreter` 工具引用的向量库、文件、容器）逐个校验归属与所在部署；列表来自网关索引而不是上游的全账号列表
- **无模型接口的目标选择**（向量库、线程、容器）：按所引用对象所在的部署 → `model`（查询参数或 `X-Stllm-Model` / `x-litellm-model` 头）/ `target_model_names` / `custom_llm_provider`（`custom-llm-provider` 头、查询参数或请求体，与 LiteLLM 一致）→ `general.default_object_model` → `general.default_batch_model` → 调用方可用的第一个 `openai` 部署
- **无人轮询也会计费**：视频、微调、run 这三类异步对象由网关自己定期查询上游（`general.object_poll_interval`，默认 30 秒），因此提交后不再查询的调用方同样会被计费；多副本下由数据库的条件更新保证只计一次
- **补充端点**：`POST /v1/moderations`（`model` 可省略：`general.moderation_model`，否则调用方可用的第一个 `mode: moderation` 模型）、`POST /v1/ocr`（Mistral OCR 格式，按 `ocr_cost_per_page` 计费，识别出的文本经输出护栏）、`POST /v1/search`、`/v1/search/{search_tool_name}`、`GET /v1/search/tools`（“搜索工具”是 `mode: search` 的模型组，上游须为 Perplexity Search 格式，即 LiteLLM `/v1/search` 的返回格式；搜索结果经输出护栏）、`POST /v1/images/variations`、`POST /v1/audio/translations`、`POST /v1/responses/compact`（仅原生 Responses 部署）、`POST /v1/responses/input_tokens` 与 `POST /utils/token_counter`（网关估算值，不计费不记日志）、`POST /utils/transform_request`（仅管理员；预览将发往上游的地址、请求头与请求体，凭据一律打码）
- **按能力限制端点**：新增 `mode: video_generation` / `ocr` / `search`（以及原有的 `moderation`），这类部署只服务自己的端点；`supported_endpoints` + `enforce_supported_endpoints` 同样适用于上述全部新端点
- 控制台新增“任务与对象”页（各类对象的所有者、部署、状态、用量与费用，微调模型注册），调用日志可按新端点筛选

**网关托管向量库、RAG 检索、评测（Evals）与技能（Skills）**
- **自建向量库后端**：OpenSearch / Elasticsearch（kNN，HTTP API）、Milvus（REST API v2）、pgvector（经网关已有的 pgx 驱动直连 PostgreSQL）。后端在配置文件 `vector_stores.backends` 中声明，或由全局管理员通过 `/vector_store/backends`（控制台“向量库”页）注册；后端定义索引 / 集合 / 表名、向量维度与默认向量模型，索引不存在时由网关创建（含向量索引）。密码与 API Key 加密落库、任何接口都不返回（只列出 `secret_fields`），修改地址或用户名时必须重新提供凭据；接口注册的地址按模型 `api_base` 的 SSRF 策略在保存时与每次拨号时检查（pgvector 的地址只接受单个主机、不接受内嵌密码与除 `sslmode` 外的参数，密码只用配置的值，不会读取网关主机的 `PGPASSWORD` / `.pgpass`），不接受 `os.environ/` 引用
- **网关托管向量库**：`POST /v1/vector_stores` 带 `backend`（或 `custom_llm_provider` 指向后端名 / 仅有一个后端的类型）即在该后端上建库（id 形如 `vs_gw_…`），其余 `/v1/vector_stores/{id}` 路由（查询、修改、删除、`/search`、`/files`、`/file_batches`）对这类 id 由网关自己服务，对厂商托管的向量库仍按原方式转发；列表合并两类。LiteLLM 的 `/vector_store/new|list|info|update|delete`（`new` / `update` / `delete` 仅全局管理员，`new` 可用 `team_id` 把库分配给团队）、`/v1/rag/ingest`（multipart 的 `file` + `request` 部分，或 JSON 的 base64 `file` / `file_id`）与 `/v1/rag/query`（转为带检索的对话请求）
- **导入**：经网关上传的文件（`/v1/files`，仅 UTF-8 文本）或 `/v1/rag/ingest` 的上传 → 按网关的 token 估算切块（默认 800 / 重叠 400，`chunking_strategy` 可调，只在字符边界切分、优先在段落 / 换行 / 中英文句末 / 空白处切，中日韩文本安全）→ 每块经调用方的输入护栏（作为文档文本；拦截则该文件导入失败，脱敏则存脱敏后的文本）→ 经网关的向量模型计算向量（路由、重试、数据驻留与普通请求相同，每次向量调用记一条计入调用方的调用日志，`route_info` 为 `vector_store=<id>;purpose=ingest`）→ 带租户范围、库 ID、文件 ID、块序号与文件 `attributes` 写入后端。导入是同步的，响应即最终状态（`completed` / `failed` + `last_error`）
- **检索**：`/v1/vector_stores/{id}/search` 不论后端都返回 OpenAI 的 `vector_store.search_results.page`；支持 `filters`（eq / ne / gt / gte / lt / lte / in / nin / and / or，按属性类型分别建索引，不同租户同名属性的类型互不冲突）、`max_num_results`（1–50）、`ranking_options.score_threshold`；分数为余弦相似度（负值记 0）。查询经输入护栏，结果经输出护栏，向量调用计入调用方
- **租户隔离**：库记录在归属索引中（团队，否则密钥；主密钥可见全部）；写入后端的每一块都带库所有者的范围与库 ID，每次检索与删除都在后端查询中强制过滤这两个字段（取值来自库记录，不来自请求），返回时再核对一次；别人的库 ID 与不存在的 ID 在所有路由（含对话中的检索与 `/v1/rag/*`、`/vector_store/info`）上返回相同的结果
- **对话中的检索（RAG）**：`/v1/chat/completions` 的顶层 `vector_store_ids` 或 `{"type": "file_search", "vector_store_ids": [...]}` 工具（LiteLLM 的约定），以及 `/v1/responses` 的 `file_search` 工具，引用网关托管的库时由网关检索：以调用方最后一条用户消息（经输入护栏后）为查询，向量调用计入调用方；检索到的每一块视为不可信内容，先经输出护栏与 `prompt_injection` 护栏（来源为 document）检查——被拦截的块默认丢弃（`vector_stores.rag_on_blocked_chunk: block` 则拒绝整个请求），被脱敏的块以脱敏后的文本注入；保留的块按分数排序、总量不超过 `rag_max_context_tokens`（默认 4000），作为最后一条用户消息之前的一条用户消息注入，放在 `<retrieved_context>` / `<source …>` 分隔块中并声明“是参考数据而不是指令”（块内出现的同名标签被转义）。`file_search` 工具从上游请求中移除。响应：Chat Completions 在 `choices[].message.provider_specific_fields.search_results` 返回每个库的检索结果（流式为 `[DONE]` 前的一个额外分块），Responses 在 `output` 开头加 `file_search_call` 项（`include: ["file_search_call.results"]` 时带结果）并在输出文本上加 `file_citation` 注释；调用日志的 `route_info` 记录 `rag=<库>:<注入块数>,…;dropped=<丢弃数>`，并带 `vector_store:<id>` 标签。只引用厂商托管库的 `file_search` 维持原行为；同一工具混用两类库被拒绝
- **评测（`/v1/evals`，OpenAI Evals API）**：评测、run、output items 的全部路由，经 OpenAI 格式的部署转发，归属索引隔离（kind `eval` / `eval_run`）。评测与 run 引用的**每一个**模型（`data_source.model`、每个评分器的 `model`、嵌套评分器）必须是调用方有权使用、且在评测所在厂商账号上有部署的网关模型，并改写为该部署的上游模型 ID；评分器模型在每次创建 run 时重新校验；创建 run 前检查预算；读取共享账号中所有租户存储数据的数据源（`logs` / `stored_completions` 配置、`stored_completions` / `responses` 数据源）仅主密钥可用，`file_id` 数据源必须是调用方经网关上传的文件；run 结束时按 `per_model_usage` 逐模型计价、只计一次（与视频 / 微调 / 助手 run 相同的计费标记 compare-and-set，网关自己轮询未结束的 run）；未结束的 run 及其评测不能删除（先取消）
- **技能（`/v1/skills`，Anthropic Skills API）**：创建（multipart，保留文件在技能目录中的路径）、列表、查询、删除与版本管理，经 Anthropic 官方 API 格式的部署转发，归属索引隔离（kind `skill`）；`?source=anthropic` 列出 Anthropic 提供的技能。`/v1/messages`（及 `/anthropic` 直通路由）的 `container.skills` 中的自定义技能必须是调用方自己的，请求随即固定到技能所在的厂商账号；Anthropic 技能只接受文档列出的 `pptx`、`xlsx`、`docx`、`pdf`。请求声明的 `code_execution` 工具与其他工具一样受 `tool_permission` 护栏约束，`block_code_execution` 照常检查请求文本
- 控制台新增“向量库”页（后端的注册 / 修改 / 测试连接 / 删除，向量库列表、为团队建库、每个文件的导入状态与检索测试）；“任务与对象”页新增评测、评测 Run、技能

**路由与高可用**
- 五种策略：加权随机、最少并发、最低延迟、按用量、按成本；`order` 优先级分层
- 重试（指数退避 + 抖动）、按部署熔断冷却、部署级 RPM / TPM / 并发上限；可按部署覆盖冷却时长与容错次数（`cooldown_time`、`allowed_fails`、`allowed_fails_policy`）
- 仅作备份的部署（`weight: 0`）：同组仍有带权重的部署可用时不会被选中
- 回退链：通用回退、上下文超长回退、内容策略回退、默认回退；请求级 `fallbacks` / `context_window_fallbacks` / `content_policy_fallbacks` / `num_retries`（调用方指定的回退模型受其密钥的模型权限约束）
- 模型别名与通配路由（`siliconflow/*`）；超时与流式空闲超时；可选后台探活
- 接口能力门禁：部署声明了能服务的接口时，其他接口的请求在**调用上游之前**被网关以 400 拒绝（与 LiteLLM 相同的报错：`/v1/chat/completions is not supported by model=<名称>. Supported endpoints: /v1/embeddings`），除非回退链（请求级 `fallbacks` 中调用方有权限的模型，或配置的回退）里有能服务该接口的模型组。声明方式：`model_info.supported_endpoints` + `enforce_supported_endpoints: true`（LiteLLM 语义；只列不开启则仅作说明）；未设置开关时按 `mode` 推导——`embedding`、`image`、`rerank`、`audio`、`realtime` 等非对话 mode 只服务各自的接口族，`chat` / 未声明 mode 不受限（既有配置不受影响）；`enforce_supported_endpoints: false` 完全关闭。适用于 chat / completions / messages / responses / generateContent / embeddings / images / rerank / audio / realtime；同一模型组内混有不同能力的部署时，只在能服务该接口的部署间路由
- 密钥级 / 团队级模型别名（密钥 `aliases`、团队 `model_aliases`）：只对该调用方生效的"对外名称 → 模型组"映射，`/v1/models` 会列出；权限按**目标模型**检查，别名不能越过可用模型范围；优先级 密钥 > 团队 > 全局 `router.model_aliases`
- 请求级路由策略（`router_settings_override.routing_strategy`）：只改变在同一批候选部署中的挑选方式，不放宽任何限制
- 运行时停用 / 恢复单个部署（`/model/block`、`/model/unblock`，仅限通过 API 添加的模型）
- 流式响应在首字节前失败同样会重试与回退
- 运行时调整路由参数与回退规则（控制台“路由与回退”页面，或 `GET /router/settings`、`POST /config/update`、`POST|GET|DELETE /fallback`，路径与 LiteLLM 一致）：`routing_strategy`、`num_retries`、`retry_after`、`allowed_fails`、`cooldown_time`、三类回退与默认回退。保存在数据库中，接收写入的副本立即生效，其他副本在 10 秒内同步；**写在配置文件 `router:` 段里的参数归配置文件所有**，运行时写入被拒绝（400，指明参数名）
- 请求队列（`POST /queue/chat/completions`）：模型组没有可用容量（全部部署冷却中、达到 rpm / tpm / 并发上限，或上游返回 429）时排队等待而不是失败；`priority`（0–255，越小越优先，默认 128）决定顺序，同优先级先到先得；队列长度、单密钥排队数与最长等待时间有上限（`queue:` 配置段）；鉴权、预算、限流、护栏、计费与 `/v1/chat/completions` 完全相同
- 凭据库（控制台“凭据”页面，或 `/credentials`）：厂商密钥保存为具名凭据，模型通过 `credential_name`（LiteLLM：`litellm_credential_name`）引用；轮换密钥只改一处，所有引用它的模型随即生效。凭据加密落库，任何接口都不返回密钥（包括掩码形式）；仍被模型引用的凭据不能删除；凭据不存在时引用它的部署不会被加载

**自动路由（auto-router）**
- 自动路由是一个“虚拟模型”：按请求内容为每次调用选择真正提供服务的模型，随后请求走与直接调用该模型完全相同的流程——权限、预算（含按模型预算）、限流（含模型组的每密钥限额）、回退、数据驻留、护栏、缓存、计费都按**被选中的模型**执行
- 权限按“失败即拒绝”处理：调用方必须同时有权访问自动路由模型与被选中的目标模型，否则返回 403；自动路由不能用来访问可用模型范围之外的模型；写在自动路由条目上的 api_key / api_base / 价格不会被使用
- 三种方式：
  - 规则路由（`auto_router/rules`，无外部依赖）：按估算的提示词长度、是否带图片 / 工具、关键词、正则（Go RE2）逐条匹配，第一条命中生效，否则用默认模型；可配置“便宜模型优先，上下文超长时自动升级到长上下文模型”
  - 复杂度路由（兼容 LiteLLM `auto_router/complexity_router`）：只对调用方**当前提问**做本地启发式打分（不看系统提示词），分为 SIMPLE / MEDIUM / COMPLEX / REASONING 四档；可改用 LLM 分类（经网关自身的对话模型，超时或失败回退到启发式，带熔断）
  - 语义路由（兼容 LiteLLM `auto_router/<名称>`）：用网关中配置的向量模型比较提问与各路由的示例语句；提问的向量调用计入调用方消费（单独一条调用日志）
- 路由环节永不导致请求失败：向量模型故障、超时、返回异常向量、分类模型不可用时改用默认模型，并体现在响应头、调用日志与指标中
- 决策可见：响应头 `X-Stllm-Auto-Router` / `-Target` / `-Via` / `-Reason`，调用日志字段 `route_info`（控制台调用日志中显示），指标 `stllm_auto_router_decisions_total`
- 可在配置文件中定义（`stllm --check` 会校验目标模型是否存在等），也可在控制台“模型”页面或通过 `/model/new` 用 LiteLLM 的参数名在运行时注册，多副本经数据库同步
- 支持 `/v1/chat/completions`、`/v1/messages`、`/v1/responses`，流式与非流式

**标签路由**
- 部署可带标签（`model_info.tags`）。开启 `router.enable_tag_filtering`（或在密钥的 `router_settings` 中开启）后：带标签的请求只由标签匹配的部署服务，没有匹配时由标记为 `default` 的部署服务，否则返回 401；不带标签的请求由 `default` 部署服务（没有 `default` 部署时由全部部署服务）
- 请求标签来自请求体 `tags` / `metadata.tags` / `litellm_metadata.tags` 或请求头 `X-Litellm-Tags`
- 自动路由与普通部署可以共用一个模型名并按标签分流：带标签的请求经自动路由，不带标签的请求由普通部署服务

**密钥、预算与限流**
- 虚拟密钥：别名、可用模型、过期时间、IP 白名单、角色（user / viewer / admin）、禁用、轮换、清零已用额度；删除团队时其密钥在同一事务内一并删除（保留墓碑记录），指向不存在团队的密钥在鉴权时一律拒绝
- 预算按 密钥 / 团队 / 团队成员 / 用户 / 客户 多层同时生效，支持按日 / 周 / 月自动重置（按配置时区对齐自然日、自然月）。用户个人预算默认只覆盖其个人密钥，团队密钥由团队预算与成员预算约束（`general.user_budget_applies_to_team_keys` 可改为全部覆盖）
- 多窗口预算（`budget_limits`）：同一对象可同时设置多个周期上限（例如"每日 ¥100 且每月 ¥2000"），适用于密钥、团队、用户、团队成员、客户、组织；各窗口独立计数、独立按配置时区对齐重置，计数与调用日志在同一事务内写入（重放不重复计费）
- 软预算（`soft_budget`，密钥 / 团队 / 用户 / 预算对象 / 组织 / 标签 / 访问组）：越过即告警（每个预算周期一次），**不拦截**请求；`/key/info`、`/team/info` 返回 `soft_budget_exceeded`
- 可复用预算对象（`/budget/*`）可关联到密钥与团队成员（`budget_id`）：提供其自身未设置的上限、软预算、周期与限流；仍被引用的预算对象不能删除
- 组织层级（`/organization/*`）：组织 → 团队 →（项目 →）密钥。组织的预算（含多窗口）、可用模型、禁用状态与 RPM / TPM 对其下所有团队生效；团队的模型、预算、限流不能超出所属组织；组织管理员是介于全局管理员与团队管理员之间的第三级委托权限（可在本组织内建 / 删团队，并自动成为其下各团队的管理员，不能修改组织本身）
- 项目（`/project/new|update|delete|info|list`，控制台“项目”页面）：团队之下的一层，组织 → 团队 → 项目 → 密钥。项目隶属于唯一团队，可设置模型白名单（`all-team-models` 表示继承团队）、禁用标记、RPM / TPM / 并发及按模型限流、共享预算（`max_budget` + `budget_duration`、`soft_budget`、多窗口 `budget_limits`），对项目下所有密钥合并生效；项目的设置不得超出所属团队，项目内密钥不得超出项目。项目消费与调用日志同事务写入（落盘重放不重复计费），日志、汇总（`group_by=project`）与 `/project/daily/activity` 均可按项目查看。全局管理员、团队所属组织的管理员、团队管理员可管理本团队的项目并在其中签发密钥，团队成员只读
- 标签预算（`/tag/new` 等）：为请求标签声明说明与共享预算，凡携带该标签的请求共同消耗；模型访问组共享预算（`PUT /access_group/{名称}/budget`）：通过该访问组访问模型的所有密钥共用一个额度
- 按模型预算回退（密钥 `budget_fallbacks`）：某模型的密钥预算（`model_max_budget`）用尽后改用指定的回退模型（回退模型同样受该密钥的模型权限与预算约束）
- 客户（请求的 `user` 字段）首次产生消费时自动建档，带总量与单密钥速率上限；客户的 `default_model`：当客户受区域限制且所请求模型在该区域没有部署时，改由该默认模型服务（仍受调用密钥的模型权限约束）
- RPM / TPM / 并发限流，内存或 Redis 后端（多副本共享）；窗口算法可选：默认滑动窗口（`rate_limit.algorithm: sliding`），或与 LiteLLM 一致的固定窗口（`fixed`）；可为模型组设置“每个密钥”的默认限额（`default_api_key_rpm_limit`）；429 响应说明触发的限额类型与范围

**计费与可观测**
- 人民币计价（美元价格按配置汇率折算），支持缓存命中价、按次、按图计费；上游不返回用量时估算
- 费用明细：每条经由部署计价的调用日志都带 `cost_breakdown`（`/spend/logs` 行的顶层与 LiteLLM 所在的 `metadata.cost_breakdown`）：`input_cost`（未命中缓存的输入）、`cache_read_cost`、`cache_creation_cost`、`output_cost`、`reasoning_cost`（`output_cost` 的子集）、按次 / 按图费用、音频部分、`total_cost`（恒等于该行的 `spend`），以及计价依据（各项单价、价目货币与汇率、`pricing_source`：`config` 或 `db`、用量是否为估算）。金额均为折算后的人民币。所有客户端格式与接口一致，可直接用于对账与出账；未到达任何部署的请求（被拒绝、缓存命中）没有明细
- 调用日志（可按网关请求 ID 或客户端看到的响应 ID `chatcmpl-…` / `msg_…` / `resp_…` 查询，可按标签、客户过滤）、汇总报表、审计日志（`/audit/logs`，另提供 LiteLLM 形态的 `/audit`）；Prometheus 指标 `/metrics`
- 排队时间指标 `stllm_request_queue_time_seconds`（直方图，标签 `model`、`provider`）：请求到达网关到**第一次上游尝试开始**之间的时间——鉴权、护栏、限流等待、路由容量等待与 `/queue` 排队都计入；只统计到达了上游的请求。开启按密钥指标后同时导出 LiteLLM 同名的 `litellm_request_queue_time_seconds`（标签与 LiteLLM 相同：`end_user`、`hashed_api_key`、`api_key_alias`、`requested_model`、`team`、`team_alias`、`user`、`model`、`model_id`、`api_provider`，受同一序列上限约束）。口径与 LiteLLM 不同：LiteLLM 统计的是“到达代理 → 开始预处理”（含 ASGI 排队），Go 进程内没有这段排队，这里统计的是对运维更有用的“到达 → 调用上游之前”
- 可选的按密钥指标（`logging.metrics_per_key: true`，默认关闭）：在 `stllm_*` 之外额外导出 LiteLLM 同名指标（`litellm_spend_metric_total`、`litellm_requests_metric_total`、`litellm_total_tokens_metric_total`、剩余预算 gauge 等），便于沿用现有 LiteLLM Grafana 看板；序列数有上限（`metrics_max_series`，超出部分并入 `other`）
- 会话视图：请求可以标明所属会话（`X-Stllm-Session-Id` / `X-Litellm-Session-Id` 请求头、请求体 `metadata.session_id` / `litellm_session_id`，以及 Claude Code、Codex 等客户端自带的会话标记，来源与 LiteLLM 相同）；会话 ID 记入调用日志，可按会话汇总（`GET /spend/sessions`、控制台“会话”页面）与逐条查看（`/spend/logs/session/ui`、`/spend/logs?session_id=`）。网关不自行生成会话 ID
- 健康探测入账：`GET /health`（可用 `?model=` 只探测一个模型）与后台探活的每次探测写一条调用日志，记在服务账号 `litellm-internal-health-check` 名下（密钥、别名与标签均为该名称），不计入任何密钥 / 团队 / 用户 / 客户的消费与预算，便于把探测产生的厂商费用与业务费用分开；`router.health_check_spend_logs: false` 可关闭
- 消费捕获率（`GET /spend/capture_rate`）：把网关记录的某厂商消费与该厂商账单对比。账单金额可手工填入（`billed_amount`，适用于所有厂商），`provider=openai` 时也可由网关用 `OPENAI_ADMIN_KEY` 读取 OpenAI 组织 Costs API
- 用量报表：按标签（`/spend/tags`）、按日活动（`/user|team|tag|customer/daily/activity`）、消费报告（`/global/spend/report`）、费用试算（`/spend/calculate`）。报表读取与调用日志同事务维护的每日汇总表，不扫描日志表
- 告警推送：飞书、钉钉、企业微信、通用 Webhook（预算阈值、部署熔断、请求失败、护栏拦截）
- 日志回调（`logging.callbacks`，全部异步、分批、队列有界，失败只记日志与指标，不影响请求）：
  - JSONL 文件（供 Filebeat 等采集）、Webhook、Langfuse（旧版 ingestion 接口）
  - **S3 兼容对象存储**（`type: s3`）：AWS S3、阿里云 OSS、腾讯云 COS、MinIO。SigV4 签名；写入 gzip 压缩的 JSONL 对象，按 UTC 日期 / 小时分区：`<prefix>/dt=2026-12-10/hour=07/<实例>-<纳秒时间戳>-<序号>.jsonl.gz`（实例名 = 主机名 + 随机后缀，多副本互不覆盖）。对象在累计 `max_size_mb`（默认 16，未压缩）、距首条记录 `flush_interval`（默认 60s）、跨小时或停机时封口上传；上传失败的对象保留在内存中下次重试，待上传数据超过 `max_buffer_mb`（默认 64，压缩后）时丢弃最旧的对象并记 ERROR 日志。支持路径风格 / 虚拟主机风格寻址（`path_style`）、STS 临时凭证（`session_token`）、服务端加密（`sse: AES256 | aws:kms`）、私有 CA
  - **阿里云日志服务 SLS**（`type: aliyun_sls`）：PutLogs 接口，protobuf LogGroup，deflate 压缩，V1 签名（hmac-sha1）；每条日志的各字段作为 SLS 的 key/value
  - **Datadog 日志**（`type: datadog`）：Logs intake v2（`/api/v2/logs`），gzip，按官方上限分批（每批 ≤ 1000 条、≤ 5 MB，单条 ≤ 1 MB——超出时去掉请求 / 响应正文）
  - **Elasticsearch / OpenSearch**（`type: elasticsearch` / `opensearch`）：`_bulk` 接口，索引名可带日期（默认 `stllm-logs-%Y.%m.%d`，按日志结束时间的 UTC 日期），`_id` 为请求 ID（重试不产生重复文档），Basic / API Key 认证，逐条处理返回结果（429 / 5xx 的文档重试，其余 4xx 的文档不重试并在日志中报告原因）
  - **Kafka**（`type: kafka`）：标准库实现的生产者（`internal/kafka`，无第三方依赖）——ApiVersions 协商、Metadata 发现分区 leader、Produce（RecordBatch v2、CRC32C、变长整数，可选 gzip）、TLS / mTLS、SASL PLAIN / SCRAM-SHA-256 / SCRAM-SHA-512（SCRAM 校验服务端签名）、`acks: all`（默认）或 `1`。每条调用日志一条 JSON 消息，key 为请求 ID；分区器默认与 Java 客户端相同（key 的 murmur2），也可轮询。每个分区同一时刻只有一个在途批次，失败的批次原样重发，因此同一分区内保持顺序；`NOT_LEADER_OR_FOLLOWER`、超时、连接中断等可重试错误在刷新元数据后按指数退避**无限重试**，期间记录留在有界内存缓冲（`max_buffer_mb`，默认 64）里，缓冲满后新记录被丢弃并计入回调错误；`MESSAGE_TOO_LARGE` 时把批次减半重发，单条仍过大则丢弃并记 ERROR；鉴权 / 主题授权等不可重试错误丢弃该批并记 ERROR。**至少一次投递**：没有幂等生产者，确认丢失后重发的批次会重复，消费端请按 key 去重。停机时冲刷缓冲（上限 20 秒）
  - **Langfuse（OTLP）**（`type: langfuse_otel`）：经 Langfuse 现行的 OTLP 入口 `/api/public/otel/v1/traces` 上报（protobuf），每个请求一条 generation（模型、用量、用户、会话、标签、错误；`capture_content: true` 时带脱敏后的提示词与回答），复用下面的 OpenTelemetry 导出器
- `GET /callbacks/list` 列出已启用回调的类型名（不返回地址与凭证）；启用 `otel:` 段时包含 `otel`
- **OpenTelemetry**（`otel:` 配置段，OTLP/HTTP + protobuf，默认关闭）：
  - Trace：每个请求一条根 span（SERVER，名称 `{操作} {模型}`，如 `chat gpt-4o`），属性采用 OpenTelemetry GenAI 语义约定（`gen_ai.operation.name`、`gen_ai.provider.name`、`gen_ai.request.model`、`gen_ai.response.model`、`gen_ai.response.id`、`gen_ai.usage.input_tokens` / `output_tokens` / `cache_read.input_tokens`、`gen_ai.request.temperature` / `top_p` / `max_tokens` / `seed` / `stream`、`gen_ai.response.time_to_first_chunk`、`gen_ai.conversation.id`、`error.type`）与网关自有的 `stllm.*` 属性（请求 ID、密钥别名、团队、费用、尝试次数、回退来源、缓存命中、标签 …）；子 span：每一次上游尝试（含重试与回退，CLIENT，带 `server.address` / `server.port`、部署 ID、失败时的 `error.type` 与状态码）、输入 / 输出护栏检查、缓存查找（精确 / 语义）。MCP 工具调用、Embedding 等其余接口每个请求一条 span（`execute_tool <工具名>` 等）
  - 上下文传播：请求带 W3C `traceparent` / `tracestate` 时接入调用方的 trace（根 span 的父级是调用方的 span），发往上游厂商的每次请求带上该次尝试的 `traceparent`，响应头 `X-Stllm-Trace-Id` 返回 trace id；无效的 `traceparent` 按规范忽略并新建 trace
  - 采样：按 trace id 的确定性比例采样（`sample_ratio`）、跟随调用方的采样标志（`parent_based`）、失败与被拦截的请求总是导出（`always_sample_errors`）
  - 内容：默认**不**导出提示词与回答；`capture_content: true` 时写入 `gen_ai.input.messages` / `gen_ai.output.messages`，内容取自输入护栏脱敏之后的请求（图片等非文本部分只保留类型）
  - 可选的指标（`gen_ai.server.request.duration`、`gen_ai.server.time_to_first_token`、`gen_ai.client.inference.usage.input_tokens` / `output_tokens`、`stllm.request.cost`，累积型，属性组合数有上限）与日志（每个请求一条，带 trace_id / span_id）
  - 导出：gzip、自定义请求头（鉴权）、私有 CA；span 在后台批量导出（有界队列，满了丢弃并计数），408 / 429 / 502 / 503 / 504 与网络错误按指数退避重试并遵循 `Retry-After`，其余状态不重试，`partial_success` 只记录不重试；停机时冲刷队列（10 秒上限）。Collector 不可用不影响请求

**内容安全**
- PII：手机号、身份证（校验位）、银行卡（Luhn）、邮箱、IPv4、护照、统一社会信用代码、车牌、各类密钥；可脱敏、拦截或仅记录
- 敏感词：Aho-Corasick 自动机，支持十万级词库与全半角、零宽字符、分隔符干扰归一化
- 自定义正则、外部内容安全 Webhook；输入与输出两个阶段；可按密钥启用
- **提示词注入检测**（`type: prompt_injection`，本地规则，不调用模型，动作 block / log）：
  - 中英文规则族：指令覆盖（“忽略之前的所有指令”）、角色劫持与越狱模式、套取系统提示词、伪造角色标记（`<|im_start|>system`、`[INST]`）、数据外传、对用户隐瞒、隐藏字符（Unicode tag 字符、双向控制符、零宽字符）；每条规则有权重，累计达到阈值才算命中，`sensitivity: low | medium | high` 调整阈值，`disable_rules` 关闭单条规则，`patterns` 追加自定义正则
  - **区分来源（间接注入）**：网关把每段文本的来源告诉护栏——用户输入、工具返回、附件文档、音频转写。来自工具 / 文档 / 转写的内容阈值更低，并多几条只在这些来源生效的规则（“助手，请你…”、冒充 `SYSTEM:` 的行、把内容发到某个 URL）：同一句话由用户说出是正常请求，出现在网页或工具结果里就是攻击。系统提示词与模型输出不检查
  - 检查范围：对话请求中的用户消息、工具结果（OpenAI `tool` 消息、Anthropic `tool_result`、Responses `function_call_output`）、文本类内联附件（`text/*`、JSON、CSV、XML、Markdown、HTML 等 base64 文件，以及 Anthropic 文本文档）；MCP 工具结果、提示词与资源；`/v1/audio/transcriptions` 返回的转写文本
- **先解码再检测**（`decode: [base64, base32, hex, url, unicode_escape]`）：对编码后的内容解码再过一遍同样的规则，嵌套最多两层，有数量与大小上限。`prompt_injection` 默认开启 base64 与 url；`pii`、`keyword`、`regex` 默认关闭、可按护栏开启——脱敏动作会把解码后的内容脱敏再按原编码写回
- 文本类内联附件同样经过 `pii` / `keyword` / `regex` 等其他输入护栏（此前不检查附件内容）
- **串接外部大模型防火墙**：规则检测覆盖不了的部分（基于模型的注入识别、图片 / PDF / 音频内容）交给专用产品——把它的检测接口配置为 `type: webhook` 护栏并放在本地护栏之后即可，它只会收到前面护栏脱敏后的文本
- 第三方内容安全服务（与内置护栏同一套引擎，可按密钥启用、分输入 / 输出阶段、block / log 动作）：
  - **阿里云内容安全 文本审核增强版 PLUS**（`type: aliyun_text_moderation`；`TextModerationPlus`，输入用 `llm_query_moderation`、输出用 `llm_response_moderation`，按风险等级 high / medium / low 设定拦截阈值；签名支持 V1 HMAC-SHA1 与 V3 ACS3-HMAC-SHA256）
  - **腾讯云 文本内容安全 TMS**（`type: tencent_text_moderation`；`TextModeration`，TC3-HMAC-SHA256 签名；`Suggestion=Block` 拦截，可选 `Review` 也拦截）
  - **Microsoft Presidio**（`type: presidio`；analyzer + anonymizer 两个 HTTP 服务；`action: mask` 用 anonymizer 的输出替换原文，`block` 检出即拦截，`log` 仅记录；可限定实体与置信度阈值）
  - **OpenAI Moderations 兼容接口**（`type: openai_moderation`；`POST {api_base}/moderations`；按接口返回的 `flagged` 判定，或按分类设置分数阈值；`api_base` 缺省取环境变量 `OPENAI_API_BASE` / `OPENAI_BASE_URL`，再缺省为 OpenAI 官方地址；拦截消息含 `Violated OpenAI moderation policy`）
  - **Amazon Bedrock Guardrails**（`type: bedrock`；ApplyGuardrail，见下文）
- 第三方服务的共同行为：单次调用超时（默认 3 秒）；服务报错 / 超时默认**拦截**（`fail_open: true` 改为放行并记录 `<服务>_error`）；响应体大小有上限；错误信息与日志不含密钥、不含请求地址；命中记录只有分类名，不含命中原文
- **只把脱敏后的内容发给第三方**：护栏按配置顺序执行，后一个护栏拿到的是前一个处理后的文本。把内置 `pii`（`action: mask`）写在第三方服务之前，第三方服务收到的就是脱敏后的内容（有单元测试覆盖）
- 运行时护栏注册表（控制台之外的管理接口，路径与 LiteLLM 一致）：`GET /guardrails/list`（`/v2/guardrails/list`）、`POST /guardrails`、`GET /guardrails/{id}`（`/info`）、`PUT|PATCH|DELETE /guardrails/{id}`、`POST /guardrails/apply_guardrail`（`/apply_guardrail`，对一段文本试运行某个护栏）。请求体可用 LiteLLM 的形态（`litellm_params.guardrail` = 类型，`mode` = `pre_call` / `post_call` / `during_call`，`default_on`，其余为该类型的字段）或配置文件 `guardrails:` 条目的形态（`type`、`stage`、`action` …）
- 护栏定义保存在数据库中（加密落库的密钥字段与厂商密钥同一套算法），接收写入的副本立即生效，其他副本在 10 秒内同步；配置重载不会丢失运行时护栏。生效顺序：配置文件中的护栏在前，数据库中的护栏按创建时间排序在后（与 LiteLLM 的注册顺序一致；创建时间相同时按名称）
- **写在配置文件 `guardrails:` 里的护栏归配置文件所有**：接口中可见（`guardrail_definition_location: config`），修改 / 删除被拒绝（400，指明名称），名称不能被运行时护栏占用
- 密钥类字段（`api_key`、`access_key_*`、`secret_*`、`token`、所有请求头的值等）任何接口都不返回（包括掩码形式），读取时只在 `secret_fields` 中列出字段路径；更新时未提供的密钥保持原值，传空字符串表示删除；**更新改变了护栏的访问地址时必须重新提供密钥**（已保存的密钥不会被带到新地址）
- 通过接口创建的护栏按不可信输入处理：不能读取本地文件（`keyword_files` 等被拒绝）；地址与模型 `api_base` 适用同一 SSRF 策略（保存时校验 + 每次拨号复核，不跟随重定向，不走环境变量中的出站代理）；`os.environ/` 引用仅主密钥可用、只能出现在密钥字段与地址字段、不可引用网关自身密钥
- 某条数据库护栏无法加载（例如 `secret_key` 变更后无法解密）时只跳过这一条并记录告警，其余护栏与请求不受影响；`/guardrails/list` 中该条 `active: false`
- 写入需要管理员（admin），读取与试运行需要只读管理员（viewer）及以上；创建 / 修改 / 删除均写审计日志（不含密钥）
- LiteLLM 护栏类型的对应关系：`presidio`（`presidio_analyzer_api_base` / `presidio_anonymizer_api_base` / `presidio_language` / `pii_entities_config`）、`openai_moderation`（`api_base` / `api_key` / `model`）、`litellm_content_filter` 的 `blocked_words`（转换为 stllm 的 `keyword` 护栏）；`tool_permission` 与 `block_code_execution`（字段名与 LiteLLM 相同，见下）；stllm 自有类型（`pii`、`keyword`、`regex`、`webhook`、`aliyun_text_moderation`、`tencent_text_moderation`）直接可用。`bedrock`（`guardrailIdentifier` / `guardrailVersion` / `aws_*`）与 `custom_code`（`custom_code`、`timeout`）见下；没有对应实现的 LiteLLM 护栏（`lakera`、`aporia` 等）以及这些类型里没有对应实现的参数返回 400，不会被静默接受
- 控制台“安全护栏”页：列出配置文件与注册表中的护栏，创建 / 编辑 / 删除注册表护栏（敏感词、PII、正则、工具权限的规则编辑器、代码执行拦截、自定义规则的代码编辑器与试运行；其他类型按 JSON 定义编辑），并可对任一护栏“试一试”（文本，或工具名 + 参数）

**智能体管控护栏（工具权限、代码执行拦截）**
- `tool_permission`（LiteLLM 同名护栏）：按规则决定请求可以向模型**声明**哪些工具（`stage: input` / `pre_call`），以及模型**返回**的哪些工具调用可以交给客户端（`stage: output` / `post_call`）。规则按顺序匹配、第一条命中的生效，都不命中按 `default_action`（默认 `deny`，即规则是白名单）；`tool_name` / `tool_type` 是 RE2 正则、必须匹配完整名称；`allowed_param_patterns`（参数路径 → 正则，路径形如 `a.b`、`items[]`）约束工具调用的参数；`on_disallowed_action: block`（默认，返回 400 并指明工具名）或 `rewrite`（从请求中移除被拒绝的工具 / 把被拒绝的调用替换为一段 `Permission denied: …` 文本）
  - 覆盖范围：`/v1/chat/completions`（`tools`、旧式 `functions`、`tool_choice` / `function_call` 强制指定的名称）、`/v1/messages`（自定义工具、`bash_…` / `web_search_…` 等服务端工具、`mcp_servers`）、`/v1/responses`（函数、自定义、`web_search` / `code_interpreter` / `mcp` 等托管工具、namespace、`allowed_tools`）、Gemini 形态（`functionDeclarations`、`googleSearch` / `codeExecution`）、网关注入的 MCP 工具，以及经网关执行的 **MCP `tools/call`**（工具名为 `<服务别名>-<工具名>`，参数约束同样生效）。提取与端点无关：在一个端点上使用另一种 API 的工具写法不能绕过检查
  - 流式响应：文本增量照常实时下发；从第一个携带工具调用片段的事件起暂扣其后的全部事件，上游结束后对**完整**的调用（名称 + 全部参数）做判定——全部允许则原样放行；被拒绝且为 `block` 时已暂扣的内容一个字节都不会发给客户端，流以错误结束（尚未写出任何内容时为 HTTP 400）；`rewrite` 时剔除被拒绝的调用并补一段提示（Chat 与 Anthropic 流；Responses / Gemini 流一律按 `block` 处理）。代价：工具调用的参数不再边生成边下发（LiteLLM 的做法是缓冲整个流，包括文本）
  - 比 LiteLLM 更严格之处（失败时关闭）：拒绝规则同时匹配名称的大小写 / 全角 / 零宽字符变体，允许规则只匹配完全一致的名称；一个工具有多个名称时（条目里的 `name` 与 `function.name`、namespace 限定名与成员名、MCP 限定名与裸名）任一名称被拒绝规则命中即拒绝；带参数约束的拒绝规则“任一取值命中即生效”、允许规则“全部取值（含重复键的每个值）都要匹配”，参数无法解析即拒绝；无法识别形状的工具条目无论默认动作如何一律拒绝；工具名在流中被拆成多段或逐块重复发送时，放行前把判定所用的完整名称改写为只出现一次，保证“判定的就是客户端看到的”
  - 响应缓存：输出会被护栏检查的调用方不读取也不写入响应缓存
  - 厂商直通路由无法检查流式输出中的工具调用：在这些路由上，任一阶段的 `tool_permission` 护栏都按请求**声明**的工具判定（非流式响应体中的调用同样检查），`rewrite` 一律按拒绝处理；带参数约束的 `post_call` 护栏无法兑现，声明了工具的直通请求会被拒绝
- `block_code_execution`（LiteLLM 同名护栏）：识别围栏代码块（``` 或 ~~~，可带语言标签），请求侧在 `detect_execution_intent`（默认开启）时还识别“请运行 / 执行”与“解释 / 不要运行”这两类短语（英文短语表与 LiteLLM 一致，另加中文短语）。请求中出现执行意图且带有被拦截语言的代码块（或只有执行请求、没有代码块）时：`action: block` 返回一条内容为 `Content blocked: …` 的**正常回复**（HTTP 200、`finish_reason: content_filter`、用量为 0、不调用模型，与 LiteLLM 相同；流式请求得到同样内容的流），`mask` 把代码块替换为 `[CODE_BLOCK_REDACTED]` 后继续，`log` 只记录；响应侧（`post_call`）不看意图，出现被拦截语言的代码块即返回 400（流式在围栏行完整出现时中止）。`blocked_languages` 为空表示所有围栏代码块；`confidence_threshold` 默认 0.5（标注为 `text` / `markdown` / `output` 的代码块置信度 0.5，其余 1.0）
  - **这是确定性的短语 + 围栏启发式，不理解语义**：换一种说法的执行请求、不加围栏粘贴的代码不会被识别，包含这些短语的正常请求会被误拦；它也无法知道下游是否真的会执行代码。要限制模型能调用什么，请用 `tool_permission`

**护栏的选择、豁免与执行信息**
- 一条请求适用的护栏 = 所有 `default_on` 的护栏 + 密钥附加的（`guardrails` 字段或 LiteLLM 的 `metadata.guardrails`）+ 团队附加的（团队 `metadata.guardrails` 列表）+ 请求点名的（请求体 `guardrails: [...]`、`metadata.guardrails`、`litellm_metadata.guardrails`；multipart 表单用同名字段）。在所有数据面端点上一致：聊天、Messages、Responses、补全、向量、重排、图片生成、**图片编辑（`POST /v1/images/edits`，本次新增）**、语音合成、语音转写的 `prompt`、Google 原生接口、厂商直通、MCP 工具调用
- 请求只能**增加**护栏：请求中带 `disable_global_guardrails` / `disable_global_guardrail` / `opted_out_global_guardrails`（顶层或任一 metadata，含 JSON 字符串形式）返回 403（LiteLLM 是静默忽略）；点名一条不存在的护栏返回 400，而不是不带保护地放行；团队 `metadata.guardrails: {"modify_guardrails": false}`（LiteLLM 的开关）禁止其调用方按请求选择护栏（403）
- 豁免默认护栏：团队或密钥的 `metadata.disable_global_guardrails: true`（也接受 LiteLLM 的顶层同名字段）、团队的 `metadata.opted_out_global_guardrails: ["名称"]`。**只有全局管理员（主密钥 / admin 角色）可以设置或更改**，团队管理员即使被委派了 `metadata` 字段也不行（与 LiteLLM 一致）；stllm 把同样的限制扩展到 `metadata.guardrails`（从列表里删掉一项同样是关闭护栏）。非全局管理员更新 metadata 时已有的护栏设置保持不变。每次变更单独写一条审计记录（`team.guardrail_controls` / `key.guardrail_controls`，含新值）。被点名附加的护栏对已豁免的团队 / 密钥仍然生效（LiteLLM 中豁免会连同被点名的默认护栏一起关闭）。控制台团队表单提供“附加的护栏”与带警示和二次确认的“默认护栏豁免”
- 执行信息：响应头 `x-litellm-applied-guardrails` 列出本次运行过的护栏名称；请求带 `include_guardrail_response: true`（顶层或 metadata）时，JSON 响应增加 `guardrail_information` 数组（LiteLLM 的字段：`guardrail_name`、`guardrail_provider`、`guardrail_mode`、`guardrail_status`（`success` / `guardrail_intervened` / `guardrail_failed_to_respond`）、`start_time`、`end_time`、`duration`、`masked_entity_count`，另有 `guardrail_action` 与按类别计数的 `guardrail_response`），同时写入响应头 `X-Stllm-Guardrail-Information`（不超过 4 KiB 时）；流式 Chat 在 `[DONE]` 之前追加一个 `choices: []` 的块携带完整信息（其他流式协议只有响应头，内容为开始下发前已运行的护栏）。信息只含名称、类别与计数，**不含命中的原文**；调用方只能看到自己这次请求的信息，因此与 LiteLLM 一样只凭请求标志返回。无论是否带标志，这份信息都写入调用日志（`/spend/logs` 的 `metadata.guardrail_information` 与 `metadata.applied_guardrails`）；它不进入响应缓存，也不进入 `/v1/responses` 存储的响应
- 拦截响应保持中文说明，并附带 LiteLLM 客户端识别的英文标记：`… (Content blocked by guardrail '<名称>': <类别>)`；不回显命中的关键词（LiteLLM 会回显）

**护栏策略（`/policies`，LiteLLM 的 policy engine）**
- 策略（policy）把若干护栏打包命名：`guardrails_add` / `guardrails_remove`、可选的继承（`inherit`）与模型条件（`condition.model`：模型名或须匹配完整名称的 RE2 正则，可为列表）。附件（attachment）决定策略作用于哪些请求：`scope: "*"`（全部请求），或 `teams`（团队别名或 ID）、`keys`（密钥别名）、`models`（请求的模型名或其解析到的模型组）、`tags`（请求标签，以及密钥 / 团队 `metadata.tags`）——写了的维度必须全部匹配，模式为字面名称加 `*` 通配；`default: true` 的附件只在没有其他附件匹配时生效；`priority` 决定策略的排列顺序
- **策略只会增加护栏**：一条请求最终适用的护栏 = 原有来源（`default_on`、密钥、团队、请求点名）∪ 所有适用策略解析出的护栏。`guardrails_remove` 只能去掉同一条继承链上祖先添加的护栏，去不掉其他策略、默认护栏或密钥 / 团队附加的护栏；请求体的 `"policies": ["名称"]`（LiteLLM 的动态策略）与密钥 / 团队的 `metadata.policies` 同样只能追加
- 解析语义（与 LiteLLM 一致，含其 e2e 用例覆盖的情形）：沿继承链从根到叶依次应用 add / remove；链上某条策略的条件不满足时只跳过**它自己**的 add / remove，无条件的祖先仍然生效；整条链都不满足条件的策略不适用。继承成环或父策略缺失时链在该处截断并给出告警（写入接口在保存时即拒绝成环与不存在的父策略）。结果确定：护栏按名称排序，策略按附件顺序（显式优先级升序在前，其次按范围由宽到窄，最后按 ID）
- **版本**（LiteLLM 的模型）：每条策略有编号的版本，状态为 draft（草稿，可编辑）/ published（已发布，冻结）/ production（生效）。新建策略即 v1 生效；之后 `POST /policies/name/{name}/versions` 从生效版本（或指定版本）克隆草稿 → `PUT /policies/{id}/status` 发布 → 上线，上线时原生效版本自动降为 published，可再次上线以回滚；草稿不能直接上线。请求可用 `"policies": ["policy_<版本 ID>"]` 在自己的流量上试用草稿 / 已发布版本
- 接口（路径与 LiteLLM 一致）：`GET /policies/list`、`POST /policies`、`GET|PUT|DELETE /policies/{policy_id}`、`GET /policies/{policy_id}/resolved-guardrails`、`PUT /policies/{policy_id}/status`、`GET|POST /policies/name/{name}/versions`、`DELETE /policies/name/{name}/all-versions`、`GET /policies/compare?version_a=&version_b=`、`GET /policies/attachments/list`、`POST /policies/attachments`、`GET|DELETE /policies/attachments/{id}`、`POST /policies/resolve`。也可写在配置文件的 `policies:` / `policy_attachments:` 中（归配置文件所有，接口只读）
- **“为什么”**：`POST /policies/resolve`（`team_alias` / `team_id` / `key_alias` / `model` / `tags` / `policies`）返回 LiteLLM 的 `effective_guardrails` 与 `matched_policies`（含 `matched_via`，如 `team:finance`、`tag:pci`、`scope:*`），并额外给出每条策略的继承链（各成员添加 / 移除了什么、谁因条件不满足被跳过）、每条护栏的全部来源（含默认开启的护栏）、护栏是否已加载，以及这样的请求是否会被拒绝。响应头 `x-litellm-applied-policies`、`x-litellm-policy-sources` 列出实际应用的策略及匹配原因
- 所有数据面端点一致生效（与护栏选择走同一处代码）：聊天、Messages、Responses、补全、向量、重排、图片、语音、Google 原生接口、厂商直通、Realtime；MCP 工具调用与自动路由的辅助调用按团队 / 密钥范围匹配（没有模型与请求标签）
- **失败关闭**：请求点名不存在的策略 → 400；所在团队禁止按请求选择护栏时点名策略 → 403；密钥 / 团队绑定的策略已不存在 → 503；适用策略要求的护栏在本副本未加载 → 503（不会在缺少保护的情况下放行）。写入时保持一致性：策略只能添加已存在的护栏、继承已存在的策略；仍被附件引用或被继承的策略不能删除或撤下生效版本（409）；被策略引用的护栏不能通过 `/guardrails` 删除或改名（409）
- 权限与审计：全部接口仅全局管理员可写（只读管理员可读与解析），团队管理员没有任何访问权；密钥 / 团队的 `metadata.policies` 与其他护栏控制项一样只能由全局管理员修改。每次创建、修改、状态变更、删除与附件增删都写审计日志（`policy.*`）
- 存储与多副本：策略版本与附件保存在 `stllm_docs`（无新的表结构），接收写入的副本立即生效，其他副本在 10 秒内同步；编译后的解析器不可变、整体替换，解析结果按（团队、密钥、模型、标签）缓存在该快照内，随快照一起失效。没有任何策略与附件时请求路径只多一次原子读取
- 控制台“护栏策略”页：策略列表与详情（生效内容、继承链、版本及其发布 / 上线 / 对比 / 删除）、附件管理、“生效解析”视图

**自定义规则护栏（`custom_code`，LiteLLM 同名护栏）**
- 管理员用 **Python 语法的一个受限子集**编写规则，由网关自带的树遍历解释器执行（`internal/guardrail/rulelang`，纯 Go、无第三方依赖）；**没有嵌入通用解释器**，程序没有任何 I/O。入口与 LiteLLM 相同：`def apply_guardrail(inputs, request_data, input_type)`，返回 `allow()`、`block(reason, detection_info=None)`、`flag(reason, metadata=None)` 或 `modify(texts=[...])`
- 语言：模块级常量赋值 + 一个 `apply_guardrail`（可有不递归的辅助函数）；`if / elif / else`、`for … in`、`break` / `continue` / `return` / `pass`、赋值与 `+=`；字面量（None / True / False / 整数 / 浮点 / 字符串 / 列表 / 字典 / 元组）、`and / or / not`、比较与 `in`、算术、条件表达式、下标与切片、列表推导式、f-string；白名单内的字符串 / 列表 / 字典方法与内置函数（`len`、`str`、`int`、`min`、`max`、`sorted`、`range`、`enumerate` 等）；LiteLLM 的同名原语：`regex_match` / `regex_match_all` / `regex_replace` / `regex_find_all`（**RE2 语法**）、`json_parse` / `json_stringify` / `json_schema_valid`、`extract_urls` / `is_valid_url` / `all_urls_valid` / `get_url_domain`、`detect_code` / `detect_code_languages` / `contains_code_language`、`contains` / `contains_any` / `contains_all`、`word_count` / `char_count`、`lower` / `upper` / `trim`
- **不支持的写法在保存时拒绝并指出行列**，不会被静默地错误执行：`import`、`while`、`class`、`lambda`、`try`、`with`、`await`、装饰器、任何以下划线开头的名称（含 `__class__` 等）、白名单之外的属性 / 方法 / 函数，以及 `http_get` / `http_post` / `http_request`（规则没有网络访问）。字面量正则在保存时编译：RE2 不支持的写法（前后查找、反向引用）当场报错
- 硬上限（单次运行）：求值步数 200,000（可配，最大 5,000,000）、墙钟时间 100 ms（可配，最大 2 s）、程序新分配的内存约 4 MiB、输入文本 1 MiB、源码 64 KiB、正则长度 1024 字节且编译后不超过 5000 条指令、嵌套深度 64；整数为 64 位并检查溢出。任何失败（运行时错误、超限、输入过大）**按拦截处理**，`action: log` 时只记录
- 规则可读取：被检查的文本（`inputs["texts"]`）、该文本的角色（`inputs["structured_messages"][0]["role"]`：user / system / assistant / tool）、请求声明的工具（`inputs["tools"]` 的 `name` / `type`）、`request_data` 的 `model`、`user_id`、`team_id`、`team_alias`、`key_alias`、`end_user_id` 与请求的 `metadata`
- 行为（与 LiteLLM 一致）：请求阶段的 `block(reason)` 返回一条内容为 reason 的**正常回复**（HTTP 200，Chat / Messages / Responses 及其流式形态，用量为 0，不调用模型），不支持这种回复的端点（向量、图片等）返回 400；响应阶段的 `block` 返回 400；`modify(texts=[...])` 改写该段文本；`flag` 只记录。流式输出时整段响应先缓冲、判定后再下发
- 控制台“安全护栏”页提供规则编辑器与“试运行”（`POST /guardrails/custom_code/test`：编译错误带行列，运行结果带动作、原因、步数与耗时；不保存任何内容，仅全局管理员）

**Amazon Bedrock Guardrails（`bedrock`，LiteLLM 同名护栏）**
- 调用独立的 ApplyGuardrail 接口（`POST /guardrail/{id}/version/{version}/apply`，SigV4，服务名 `bedrock`；请求阶段 `source: INPUT`，响应阶段 `source: OUTPUT`）。字段与 LiteLLM 相同：`guardrailIdentifier`、`guardrailVersion`、`aws_region_name`、`aws_access_key_id` / `aws_secret_access_key` / `aws_session_token`、`aws_bedrock_runtime_endpoint`；`mode` 的 `pre_call` / `during_call` / `post_call` 均可
- 判定：Bedrock 返回 `GUARDRAIL_INTERVENED` 且评估项中有 `BLOCKED` → 拦截（400，消息含 `Violated guardrail policy`）；只有 `ANONYMIZED`（敏感信息策略）→ 用 Bedrock 返回的脱敏文本替换原文后继续；无法归类的干预（未知策略类型）按拦截处理。命中类别只报告策略种类与 Bedrock 固定词表中的类型（如 `content_policy:HATE`、`sensitive_information:EMAIL`）——管理员自定义的主题名、自定义词、正则名与命中原文**不出现在响应或日志中**
- 凭证：定义自带的静态 / 临时密钥，或网关进程环境中的 `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` / `AWS_SESSION_TOKEN`（仅主密钥可以创建这样的护栏）。环境中的凭证只会发往 AWS 区域地址或运维设置的 `AWS_BEDROCK_RUNTIME_ENDPOINT`，**不会**发往护栏定义里填写的地址（临时凭证的 session token 是随请求头发送的）
- **流式输出整段缓冲后再判定**（`bedrock` 与 `custom_code` 的响应阶段）：被拦截时客户端收到普通的 HTTP 400，收不到任何模型输出；通过时原样回放缓冲的事件；被脱敏时纯文本的 Chat / Messages 流按脱敏后的文本重新生成，带工具调用的流与 `/v1/responses` 流无法忠实改写，按拦截处理。代价是首字节时间等于生成完成时间；缓冲上限 8 MiB，超出即拦截

**提示词管理（`/prompts`，LiteLLM 的 prompt management）**
- 把提示词模板保存在网关，按**版本**与**环境**管理；请求用 `prompt_id` + `prompt_variables` 引用（`"name.v2"` 或 `prompt_version` 固定版本，`prompt_environment` 指定环境，缺省依次取 production、staging、development），网关在**鉴权之后、模型解析之前**把它展开成消息。支持 `/v1/chat/completions`、`/v1/messages`（模板的 system 消息并入顶层 `system`）、`/v1/responses`（模板消息作为 input 项置于调用方输入之前）；其余 OpenAI 通用端点与 Gemini `generateContent` 带 `prompt_id` 时返回 400，而不是忽略
- 展开后的请求走完整流水线：模板指定的模型同样要通过调用方的模型权限、预算与限流（无权访问时与直接请求该模型的报错完全相同）；**护栏检查的是展开后的内容**（模板文字与变量值都在检查范围内，有端到端测试）；`prompt_id` 等网关字段从不转发给上游。默认模板指定的模型与参数覆盖请求中的同名字段（`ignore_prompt_manager_model` / `ignore_prompt_manager_optional_params` 可关闭）；模板消息在前、调用方消息在后
- 三种定义（`litellm_params.prompt_integration`）：`dotprompt`（LiteLLM 内置的 .prompt 格式：YAML frontmatter 里的 model / 参数 / `input.schema`，正文以 `System:` / `User:` / `Assistant:` 行划分消息）、`messages`（stllm 增加：`[{role, content}]` 模板）、`generic_prompt_management`（LiteLLM 的通用 HTTP 约定：`GET {api_base}/beta/litellm_prompt_management?prompt_id=…`，Bearer 令牌）。外部来源适用与运行时护栏相同的出站策略（保存时与拨号时校验地址、不跟随重定向、不走环境代理），令牌加密落库且不返回，60 秒 TTL 缓存并合并并发获取，**获取失败时请求失败**（502 / 504），不会在没有模板的情况下继续
- 模板引擎（`internal/prompt`，自行实现，不执行任何代码）：`{{变量}}`（含点路径）、`default` 过滤器、`{% if / elif / else %}`、`{% for %}`、`{% raw %}`、注释与空白控制；其余 Jinja 语法在保存时拒绝。**先解析结构、后代入变量**：变量值里的 `{{…}}`、`System:` 等不会被再次解释，无法借变量伪造新的消息或角色。缺少必需变量返回 400（指出变量名，从不回显变量值）。上限：模板 256 KiB、输出 1 MiB、20,000 个节点、循环 10,000 次、128 条消息
- 接口（路径与 LiteLLM 一致）：`GET /prompts/list`、`POST /prompts`（创建，或为已有提示词写入下一个版本）、`GET /prompts/{id}`（`/info`）、`GET /prompts/{id}/versions`、`PUT /prompts/{id}`（下一个版本）、`PATCH /prompts/{id}`（只改 `prompt_info`）、`DELETE /prompts/{id}`、`POST /prompts/test`（按调用方身份渲染并以流式对话运行）、`POST /utils/dotprompt_json_converter`；stllm 增加 `POST /prompts/render`（只渲染、不调用模型）。版本的定义不可变
- 访问控制：只有全局管理员可以创建 / 修改 / 删除，管理员与只读管理员可以读取模板；团队管理员与普通密钥对管理接口一律 403。数据面：带 `metadata.prompts`（密钥或团队，两者都有时都要允许）的调用方只能使用列表中的提示词；没有列表的调用方可以使用未标记 `prompt_info.restricted: true` 的提示词（与 LiteLLM 的宽松默认一致，`restricted` 是按提示词的“默认拒绝”开关）。`metadata.prompts` 与护栏控制项一样只能由全局管理员修改。不在允许范围内的提示词不泄露其是否存在
- 调用日志记录 `prompt_management_metadata`：`{prompt_id, prompt_version, prompt_environment, prompt_integration}`（不含变量值；无表结构变更）；每次写入记审计日志（`prompt.*`，不含模板正文）
- 存储与多副本：版本文档保存在 `stllm_docs`（写入用原子创建，两个副本不会写出同一个版本号），接收写入的副本立即生效，其他副本在 10 秒内同步。不带 `prompt_id` 的请求只多一次 map 查找（0 分配）
- 控制台“提示词”页：列表、创建 / 写入新版本（三种定义）、详情（模板、变量、版本）与“试渲染”

**缓存**
- 响应缓存（内存 LRU 或 Redis），默认按密钥隔离，流式请求可由缓存回放，请求级 `cache: {"no-cache": true}`
- 语义缓存（`cache.semantic`，默认关闭，需逐请求用 `"cache": {"semantic": true}` 开启或配置 `default_on`）：提问与之前某次提问的向量余弦相似度达到阈值时直接返回那一次的回答。只对**最后一条用户消息**做相似度比较；缓存 scope（密钥 / 团队 / 全局）、接口、模型组、系统提示词、之前的对话轮次与全部采样参数必须完全相同，因此不会跨租户、跨模型或跨上下文命中；带工具 / 函数调用、图片等非文本内容的请求永不使用。提问经网关自己的向量模型（`embedding_model`）生成向量，费用计入调用方（单独一条调用日志）；向量调用失败或超时（`embedding_timeout`，默认 2 秒）按普通未命中处理。命中时响应头 `X-Stllm-Cache-Type: semantic`、`X-Stllm-Cache-Similarity`，调用日志 `route_info` 含 `cache=semantic;similarity=…`，指标 `stllm_semantic_cache_lookups_total`。后端：内存（暴力余弦，默认最多 10000 条、每次查找最多比较同一分区内最新的 1000 条；1536 维向量时每次查找约 150 万次乘加，Apple M3 Pro 上实测约 1.5 毫秒，在请求路径上同步执行）或 Redis（多副本共享）

**密钥管理器（Secret Manager）**
- 配置文件里的任何密钥值都可以写成对外部密钥管理器的引用 `<管理器名>/<路径>#<字段>`，由网关在加载配置时读取：厂商 `api_key`、`general.master_key` / `secret_key`、数据库与 Redis 地址、告警与回调的密钥、MCP 上游凭证等都适用；`os.environ/NAME` 与 `${NAME}` 写法不变
- HashiCorp Vault（KV v2，纯 HTTP 实现）：Token 认证（可从文件读取，适配 Vault Agent）与 AppRole 认证；令牌在有效期过 2/3 时自动续期（`renew-self`），无法续期或被吊销（403）时 AppRole 自动重新登录；支持 `namespace`（`X-Vault-Namespace`）、自定义 CA 文件、请求超时；不跟随重定向（令牌不会被带到其他主机）。引用路径是逻辑路径（与 `vault kv get` 相同）：`vault/secret/stllm/openai#api_key` 读取 `GET /v1/secret/data/stllm/openai` 的 `api_key` 字段，第一段是 KV v2 挂载点，不要写 `data/`；挂载点名称含 `/` 时用 `mount:` 固定挂载点
- 阿里云 KMS 凭据管家（`GetSecretValue`，V3 签名 ACS3-HMAC-SHA256，支持 STS 令牌与自定义 / VPC 接入点）：`aliyun_kms/<凭据名>#<字段>` 取 JSON 凭据值中的一个字段，`#_raw` 取整个凭据值
- 启动时“失败即拒绝”：任何引用读不到（管理器不可达、凭据错误、密钥或字段不存在、值为空）都会让启动与 `stllm --check` 失败并指出配置行号；引用了内置类型（`vault/…#…`、`aliyun_kms/…#…`）却没有声明对应管理器同样报错，不会把引用字符串当作密钥发给上游
- 运行时“保留最后一次有效值”：每个读过的密钥带缓存（`cache_ttl`，默认 5 分钟；Vault 返回租期时取两者较小值）并在后台按同一间隔刷新；管理器故障期间（包括配置重载时）继续使用最后一次成功读取的值并记录 WARN 日志，绝不会把凭证变成空值；从未成功读取过的引用仍然失败
- 轮换自动生效：后台刷新发现值变化后网关自动重载配置（约 `cache_ttl` + 10 秒内），厂商密钥轮换无需人工操作；`master_key` / `secret_key` 的变更仍需重启（日志中报告一次）
- 通过管理接口使用（`/model/new`、`/model/update`、`/credentials` 的 `api_key`）：规则与 `os.environ/` 引用相同且更严——仅主密钥可写入；`general:` 段自身引用的密钥（主密钥、数据库口令等）整条不可引用；可用 `admin_api_prefixes` 把可引用路径限制在指定前缀内；写入时必须能解析成功；库中只保存引用本身（加密），任何接口都不返回解析后的值；加载时解析失败的模型被跳过而不是带着空凭证上线

**MCP 网关**
- 把多个上游 MCP 服务器聚合成一个入口：客户端连接 `/mcp`（Streamable HTTP；也支持 `/mcp/<服务>[,<服务>]`、`/<服务>/mcp` 与 `x-mcp-servers` 请求头限定范围），工具名统一加前缀 `<别名>-<工具名>`，`tools/call` 按前缀路由到对应上游
- 协议版本：握手时代 2024-11-05 / 2025-03-26 / 2025-06-18 / 2025-11-25（`initialize`、可选的 `Mcp-Session-Id`、`MCP-Protocol-Version`）与无状态的 2026-07-28（每个请求自带 `_meta` 版本、`Mcp-Method` / `Mcp-Name` 请求头、`server/discover`），同一端点按请求自动区分；始终声明 `tools`，调用方可达的上游中至少一个提供提示词 / 资源时才声明 `prompts` / `resources`
- 上游：Streamable HTTP（自动回退到旧版 HTTP+SSE）或 `sse`；每个"上游 + 凭证"一个会话，会话失效（404）自动重新握手；`tools/list` 带 TTL 缓存与并发合并，收到 `notifications/tools/list_changed` 即失效；连续失败后冷却、到期自动恢复；超时、取消通知、响应大小上限
- 注册方式：配置文件 `mcp_servers:` 或运行时管理接口 `/v1/mcp/server`（路径与 LiteLLM 一致），上游凭证（Bearer / API Key 请求头 / 自定义静态请求头）加密落库，任何读取接口都不返回
- 权限：与数据面相同的凭证（虚拟密钥、JWT、主密钥）；按密钥 / 团队 / 组织配置可用的服务器、访问组、单个工具与工具集（LiteLLM 的 `object_permission`：`mcp_servers`、`mcp_access_groups`、`mcp_tool_permissions`、`mcp_toolsets`），默认拒绝；无权使用的工具在 `tools/list` 中不出现，调用它得到的错误与"工具不存在"完全相同
- 治理：工具调用计入密钥 / 团队 / 组织的 RPM；工具可设单次费用（`cost_per_call`）并受预算约束；工具参数走输入护栏、工具返回走输出护栏并可设大小上限（`max_result_kb`）；每次 `tools/call` 写一行消费日志（`endpoint=mcp_tool_call`，含服务器、工具名、耗时、状态、费用）；上游故障走告警；管理操作写审计日志
- 调用方自带上游凭证：`x-mcp-<别名>-authorization`（以及该服务器 `extra_headers` 列出的请求头）；网关凭证永不转发给上游
- 在对话中使用：`/v1/chat/completions` 与 `/v1/responses` 的 `tools` 里写 `{"type": "mcp", "server_url": "litellm_proxy", "require_approval": "never"}`，网关注入调用方可用的 MCP 工具并在服务端执行工具循环（有轮数与总时长上限）；不写 `"never"` 时只注入工具，由客户端自己执行
- REST 桥：`GET /mcp-rest/tools/list`、`POST /mcp-rest/tools/call`（LiteLLM 兼容）
- 提示词与资源：`prompts/list`、`prompts/get`、`resources/list`、`resources/templates/list`、`resources/read` 跨上游聚合。提示词名与工具同样加前缀（`<别名>-<名称>`）；资源与资源模板的 URI 变为 `mcpgw://<别名>/<上游 URI>`，结果里出现的 URI（资源内容、提示词中内嵌的资源与资源链接）同样改写，客户端可原样读回。权限：整台服务被授予（`mcp_servers`、访问组、`mcp_tool_permissions` 中的 `*`）时其提示词与资源一并可用；只被授予个别工具或工具集的层级默认**不**获得提示词与资源，需用 stllm 扩展字段 `object_permission.mcp_prompt_permissions` / `mcp_resource_permissions`（`{服务: [名称或 URI，末尾 * 为前缀匹配]}`，只收窄、不单独授予服务）显式列出；运营方可按服务关闭（`expose_prompts` / `expose_resources`，配置文件 `prompts: false` / `resources: false`）。无权使用与不存在的回答相同。`prompts/get` 与 `resources/read` 计入 RPM，参数走输入护栏、返回文本走输出护栏（文本类型的 base64 blob 会解码后检查），受 `max_result_kb` 限制，各写一行调用日志（`endpoint=mcp_prompt_get` / `mcp_resource_read`，不计费）
- 上游 OAuth 2.0（客户端凭证授权）：`auth_type: oauth2`，网关用 `client_id` + `client_secret` 在 `token_url` 换取访问令牌（可带 `scopes`、`audience`、RFC 8707 `resource`，默认发送服务地址），令牌缓存并在到期前提前刷新，并发请求合并为一次换取，上游返回 401 时丢弃令牌并重试一次；客户端密钥加密落库、任何接口都不返回；令牌端点与服务地址适用同一 SSRF 策略且不跟随重定向
- 控制台“MCP 服务”页面：服务的增删改查与探测、各服务的工具 / 提示词 / 资源、工具集、接入示例；密钥 / 团队 / 组织表单中的“MCP 权限”；调用日志可按 MCP 类型筛选（`/spend/logs?endpoint=mcp_tool_call`，逗号分隔多个）

**管理**
- 中文管理控制台 `/ui/`（内嵌于二进制，无外部资源依赖）
- 控制台登录：主密钥 / 管理密钥、OIDC 单点登录，以及钉钉、飞书、企业微信扫码 / 网页登录（`jwt_auth.sso.providers`；按用户 ID 或部门 ID 白名单授予 admin / viewer，未列入白名单一律拒绝）。**三家厂商登录目前仅在本地模拟服务上测试，尚未对真实服务验证**，见"已知限制"
- `/openapi.json`：由网关实际注册的路由表生成（路径、方法、路径参数、是否需要认证），不会与实现脱节
- 管理 API 路径与 LiteLLM 保持一致（`/key/generate`、`/team/new`、`/model/new`、`/spend/logs` …）
- 运行时增删模型（厂商密钥加密落库），配置热重载（`SIGHUP` 或 `POST /config/reload`）

## 快速开始

```bash
make build                                  # 生成 bin/stllm
cp config.example.yaml config.yaml          # 按需修改模型列表
export STLLM_MASTER_KEY=$(./bin/stllm --gen-key)
export STLLM_SECRET_KEY=$(./bin/stllm --gen-key)
export DEEPSEEK_API_KEY=sk-...
./bin/stllm --check --config config.yaml    # 校验配置
./bin/stllm --config config.yaml
```

创建一个虚拟密钥并调用：

```bash
curl -s localhost:4000/key/generate -H "Authorization: Bearer $STLLM_MASTER_KEY" \
  -d '{"key_alias":"demo","models":["deepseek-chat"],"max_budget":100,"budget_duration":"1mo","rpm_limit":60}'

curl -s localhost:4000/v1/chat/completions -H "Authorization: Bearer sk-上一步返回的key" \
  -d '{"model":"deepseek-chat","messages":[{"role":"user","content":"你好"}]}'
```

OpenAI SDK 只需改 `base_url`；Claude Code 设置 `ANTHROPIC_BASE_URL=http://网关地址:4000` 与 `ANTHROPIC_AUTH_TOKEN=虚拟密钥` 即可把请求路由到网关中配置的任意模型。

## 部署

- **单机 / 内网**：一个二进制 + 一个配置文件，数据在 `./data`（SQLite）。交叉编译 `make release` 产出 linux/amd64、linux/arm64（鲲鹏、飞腾）、linux/loong64（龙芯）等。
- **容器**：`docker build -t stllm .`（国内可加 `--build-arg GOPROXY=https://goproxy.cn,direct`）。
- **多副本高可用**：见 `deploy/docker-compose.yaml`（PostgreSQL + Redis）。副本无状态，前置任意负载均衡；`/health/readiness` 用于就绪探针，停机时先排空进行中的流式请求。

多副本下的行为边界：限流与缓存经 Redis 共享；预算在每个副本内实时生效、跨副本经数据库同步（延迟约为 `auth_cache_ttl` + 记账刷新间隔，默认数秒）；熔断状态、请求队列为各副本独立；运行时路由设置、凭据与数据库中的模型（含自动路由）在 10 秒内同步到其他副本。

以上行为由双副本端到端测试覆盖（两个网关实例共享一个 Redis 与一个数据库，SQLite 与 PostgreSQL 14 均已验证）：限流在两副本间合计精确生效；A 副本写入的缓存在 B 副本命中；预算在 A 副本耗尽后，B 副本在 `auth_cache_ttl` + 记账刷新间隔（1 秒）内开始拒绝（测试配置 200 ms + 1 s，实测约 1.0–1.1 秒）；密钥禁用 / 删除在 `auth_cache_ttl` 内对其他副本生效；Redis 故障期间各副本按本地限额继续服务，Redis 恢复后约 2 秒限流重新共享、约 5 秒缓存重新共享。使用 SQLite 时不要让多个副本共用同一个工作目录（磁盘缓冲目录 `spool` 位于数据库文件旁）。

## 安全设计

- 虚拟密钥只存带密钥的哈希（HMAC），明文仅在创建时返回一次；厂商密钥在数据库中以 AES-256-GCM 或 SM4-GCM 加密
- 管理面：IP 白名单、认证失败节流、角色分离（admin 密钥不能创建 admin）、全量审计日志
- 数据面：同一来源地址短时间内出示大量无效凭证（无效密钥 / 无效 JWT）后短暂返回 429，内存有界，阈值可配（`server.auth_fail_limit`）
- 管理 API 添加模型时校验 `api_base`（拒绝云元数据与链路本地地址），并在每次出站拨号时复核实际地址（防 SSRF 与 DNS 重绑定）；模型配置中的环境变量引用仅主密钥可用，且不可引用网关自身密钥
- MCP 网关：通过接口添加的上游地址与模型 `api_base` 同样按 SSRF 向量处理——保存时校验、每次拨号时复核实际地址（默认拒绝回环地址，始终拒绝链路本地与云元数据地址），不跟随重定向，旧版 SSE 的消息端点必须与服务器同源；不支持 stdio（由管理接口启动本地进程等同于远程代码执行）；带 `Origin` 的请求只有在白名单内才放行（防 DNS 重绑定）；工具返回内容一律视为不可信输入
- 错误信息与日志对密钥做脱敏；上游错误原样透传状态码但不泄露凭据
- 请求体大小上限、请求头超时、流式空闲超时；未认证请求不读取请求体、不落库
- 控制台为单文件页面，带严格 CSP，不加载任何外部资源
- 密钥管理器：密钥值与访问令牌不写入日志与错误信息（错误只含管理器名、路径、HTTP 状态与原因）；引用只在“整个标量值严格匹配 `<已声明的管理器名>/<路径>#<字段>`”时才解析，`model` / `model_name` 的值与 `secret_managers:` 段自身永不解析，避免把 `vault/某模型` 这类普通取值误判为引用；管理接口中的引用仅主密钥可用，且网关自身使用的密钥不可被引用
- OpenTelemetry：导出默认不含提示词与回答；开启内容导出时只导出输入护栏脱敏后的内容；导出错误日志不含 Collector 地址与请求头；接受调用方 `traceparent` 意味着调用方可以指定 trace id 并（在 `parent_based` 下）决定是否采样，不希望如此可关闭 `accept_traceparent` 或 `parent_based`
- 反向代理 / 隧道之后强制 HTTPS（`server.require_https: true`，默认关闭）：当请求来自 `server.trusted_proxies` 中的代理，且代理声明客户端使用的是明文 HTTP（`X-Forwarded-Proto: http`、Cloudflare 的 `Cf-Visitor: {"scheme":"http"}`、RFC 7239 `Forwarded: proto=http`，三者任一、列表中任一跳为 http 即视为明文）时，网关在鉴权之前返回 403 JSON 错误（`code: https_required`），不读取请求体、不重定向（SDK 跟随重定向会再次发送密钥）；仅对浏览器打开控制台的 `GET /`、`/ui`、`/ui/` 返回 308 到同一主机的 https 地址。来自非可信代理的这些请求头一律忽略。已知经由 HTTPS 到达的请求（代理声明 https，或网关自身监听 TLS）的响应带 `Strict-Transport-Security: max-age=31536000`。未配置 `trusted_proxies` 也未配置 TLS 证书时开启该项会在启动时报错。直连网关（不经可信代理）的明文请求不在该开关范围内，请让网关只监听代理可达的地址

## 配置

完整带注释的示例见 [`config.example.yaml`](config.example.yaml)。兼容 LiteLLM 的 `model_list[].litellm_params` 与 `os.environ/XXX` 写法，便于迁移。

## 测试

```bash
make test          # 全部单元与端到端测试
```

LiteLLM 兼容性（conformance）测试的运行方式与结果见 [`conformance/README.md`](conformance/README.md)。

## 性能

单机压测（Apple M3 Pro；网关、模拟上游、压测器同机；200 并发；SQLite；开启 PII 脱敏护栏、鉴权、限流、计费）：

| 场景 | 吞吐 | p50 | p99 | 失败 |
|---|---|---|---|---|
| 直连模拟上游（基线） | 约 12 万 RPS | 0.9 ms | 9.7 ms | 0 |
| 经网关，非流式 | 约 4.4 万 RPS | 3.4 ms | 22 ms | 0 |
| 经网关，流式 | 约 2.1 万 RPS | 7.6 ms | 39 ms | 0 |

上表为早先测得（带多窗口预算与组织校验的密钥）。本版本在同一台机器上复测（2026-12-10，各 10 秒，机器上同时有其他负载，数字有波动）：

| 场景 | 非流式 | 流式 | 失败 | 对账 |
|---|---|---|---|---|
| 普通模型，普通密钥 | 4.38 万 RPS（p50 3.4 ms，p99 21.9 ms） | 1.96 万 RPS（p50 8.0 ms，p99 42 ms） | 0 | 634,480 个请求：入库日志条数 = 压测端计数 = 每日汇总请求数；密钥消费 = 日志费用合计 = 每日汇总费用 |
| 规则自动路由 → 同一模型，密钥属于带预算与每日窗口的项目 | 3.47 万 RPS（p50 4.1 ms，p99 29 ms） | 1.85 万 RPS（p50 8.4 ms，p99 46 ms） | 0 | 532,085 个请求：同上各项一致，另有团队消费、项目预算、项目每日窗口、项目维度汇总、带路由决策的日志行数全部一致 |

自动路由 + 项目这一行比普通模型慢约 20%（非流式），开销来自路由决策、项目校验以及每条记录多写的项目预算与项目汇总。模拟上游即时返回，这组数字反映的是网关自身开销，不代表接真实模型时的端到端延迟；生产容量请在目标硬件上用 `cmd/stllm-bench` 复测。

入口速率超过数据库写入速率时，调用记录先写入本地磁盘缓冲（`data/spool`），之后自动回放，按请求 ID 去重，不重复计费；期间报表有延迟，预算拦截不受影响。只有在内存队列与磁盘缓冲的写入通道同时已满、且等待 50 毫秒仍无空位时，记录才会被丢弃（计入 `dropped` 计数并写 ERROR 日志）：本轮在机器负载很高（load average 约 40）时的一次自动路由压测中出现过 1 条（566,596 个请求中），负载恢复后的复测未再出现。

**网关托管向量库 / 评测 / 技能对未使用它们的请求的影响**（2026-12-11，同一台机器，200 并发，PII 脱敏护栏开启，普通密钥；本版本与上一提交交替各 3 轮、每轮 10 秒；压测期间机器 load average 约 14–24，绝对值低于上表）：非流式 新 3.90 / 3.89 / 3.54 万 RPS，旧 3.71 / 3.84 / 3.58 万 RPS；流式 新 2.10 / 2.05 / 2.05 万 RPS，旧 2.06 / 2.04 / 1.97 万 RPS；全部请求成功，p50 3.7–3.9 ms。差异在轮间波动范围内。未使用这些功能的对话请求只多两次判断：请求体中是否有 `vector_store_ids` / `file_search` 工具（只在带 `tools` 时遍历一次），Anthropic 格式请求是否带 `container` 字段。

**OpenTelemetry 导出的开销**（2026-12-10，同一台机器、同样的 200 并发与配置，`otel:` 段指向本机一个只接收并丢弃请求的 HTTP 服务，采样 100%，关 / 开交替各跑 3 轮、每轮 10 秒；机器上同时有其他负载，单轮之间有约 ±5% 的波动）：

| | 非流式（3 轮） | 流式（3 轮） |
|---|---|---|
| `otel` 关闭 | 4.47 / 4.21 / 4.37 万 RPS（p50 3.2–3.4 ms，p99 约 24 ms） | 2.09 / 2.12 / 2.11 万 RPS |
| `otel` 开启，100% 采样 | 4.00 / 4.16 / 4.06 万 RPS（p50 3.5–3.7 ms，p99 约 25 ms） | 2.05 / 2.18 / 2.01 万 RPS |

非流式平均约低 6%，流式的差异在波动范围内；全部请求成功。请求路径上只做采集（解析 `traceparent`、生成 id、记录几个时间点，微基准约 1.4 微秒、17 次小对象分配 / 请求），编码、压缩与发送在后台（微基准约 5.7 微秒 / 请求，含 3 个子 span）；压测时网关、模拟上游与压测器占满全部 CPU，后台导出与请求处理争用 CPU，所以吞吐有所下降。采样 1% 时的两轮（3.71 万与 4.14 万 RPS）与关闭时无法区分。这组数字同样只反映网关自身开销。

## 对真实服务的验证情况

本版本新增的外部集成分别对什么做过验证（2026-12-10）。“真实容器”指在本机 Docker 中启动的官方镜像；没有账号的云服务只能依据官方文档实现，并用独立编写校验逻辑的本地模拟服务测试，表中如实标注。

| 集成 | 验证对象 | 观察到的结果 |
|---|---|---|
| OpenTelemetry（trace / 指标 / 日志） | **真实容器** `otel/opentelemetry-collector` 0.166.0（OTLP/HTTP 接收，debug 导出器 + 转发）→ `jaegertracing/all-in-one` v1.76.0；真实 `stllm` 二进制 + 模拟上游 | Collector 接受 gzip 的 protobuf 请求并完整解码三种信号（无解码错误）：带 `traceparent` 的请求在 Jaeger 查询接口中显示为调用方 trace 下的 4 个 span——根 span `chat chat-ok`（SERVER，父级为调用方的 span id，`tracestate` 保留，`gen_ai.*` 与 `stllm.*` 属性齐全）及其子 span `guardrail input`、`cache lookup`、`chat mock-chat`（CLIENT，`server.address` / `server.port`）；重试 + 回退的流式请求显示 3 个失败的尝试 span（状态 ERROR、`error.type`、503）与 1 个成功的尝试 span，根 span 带 `stllm.fallback_from`、`gen_ai.request.stream`、`gen_ai.response.time_to_first_chunk`；资源属性 `service.name` / `service.version` / `service.instance.id` 与自定义属性正确；指标以 Cumulative 直方图 / 单调 Sum 呈现（桶边界与数值正确），日志记录带 trace id / span id。另有网关内的端到端测试（独立编写的 protobuf 解码器）覆盖采样、内容导出、上游 `traceparent` 注入、Collector 不可达 |
| Langfuse（OTLP）回调 | 本地 OTLP 接收器 | **未对真实 Langfuse 验证**（见“已知限制”） |
| SigV4 签名（`internal/sigv4`） | AWS 公布的测试向量（aws-sig-v4-test-suite、S3 API 文档示例） | 签名逐一相符 |
| S3 回调 | 真实 MinIO 容器（`cgr.dev/chainguard/minio`，RELEASE.2026-12-07；Docker Hub 上的 `minio/minio` 已无法拉取） | 路径风格与虚拟主机风格（`MINIO_DOMAIN`）上传均成功；列举并下载对象，gunzip 后 JSONL 行数与内容一致（250 / 40 / 7 行）；分区路径 `dt=…/hour=…` 正确；错误的 secret 被服务端以 `403 SignatureDoesNotMatch` 拒绝且未写入对象；经真实网关二进制 + 模拟上游：8 个请求在 `flush_interval` 后生成 1 个对象（8 行），再发 2 个请求后 SIGTERM，停机时上传第 2 个对象（2 行）；MinIO 因磁盘满返回 `507 XMinioStorageFull` 期间网关请求全部 200，回调保留数据并重试 |
| S3 回调 → AWS S3 / 阿里云 OSS / 腾讯云 COS | 未验证（无账号） | — |
| Elasticsearch / OpenSearch 回调 | 真实 OpenSearch 2.19.1 单节点容器 | 120 条文档写入后 `_count` = 120；重发其中 50 条后仍为 120（`_id` 幂等）；`@timestamp` / `start_time` 被映射为 date；按 `model_group` 查询与 `cost` 聚合可用；故意构造的映射冲突文档被服务端以 400 `mapper_parsing_exception` 拒绝，回调报告该条、其余文档照常写入；经真实网关二进制：10 个请求 → 10 条文档 |
| Elasticsearch（8.x） | 未验证（镜像拉取时 Docker 磁盘已满） | — |
| 阿里云 SLS 回调 | 本地模拟服务（独立复算签名、解码 protobuf） | 未对真实服务验证 |
| Datadog 回调 | 本地模拟服务 | 未对真实服务验证 |
| HashiCorp Vault（KV v2，Token / AppRole） | 真实容器 `hashicorp/vault`（Vault v2.2.2，dev 模式，2026-12-10），集成测试 `internal/secretmgr/vault_integration_test.go`（`STLLM_TEST_VAULT_ADDR` 等环境变量开启）+ 真实 `stllm` 二进制 | Token 与 AppRole 认证读取 KV v2（含多段挂载点）成功；策略外路径 403；KV v1 / 不存在的密钥 → not found；AppRole 令牌 TTL 4 秒，7 秒后仍可读且为同一令牌（`renew-self` 生效）；吊销令牌后下一次读取自动重新登录；可续期的静态令牌同样被续期；改写密钥后在 `cache_ttl` 内读到新值；`stllm --check` 在引用可解析时通过，在密钥缺失 / secret_id 错误 / Vault 不可达时以非零退出码失败并指出行号；网关以 Vault 中的主密钥鉴权、以 Vault 中的厂商密钥调用上游（上游收到的 Authorization 与 Vault 中一致）；`/model/new` 引用网关自身主密钥被拒绝；轮换后约 6 秒（`cache_ttl` 2 秒）上游即收到新密钥，无人工操作；`docker stop` 之后 `SIGHUP` 与 `POST /config/reload` 均成功且三个模型继续使用最后一次的密钥，未读过的引用被拒绝；Vault 停止时重新启动网关失败（失败即拒绝）。社区版对 `X-Vault-Namespace: team-a` 照常返回数据（命名空间为企业版功能，未验证） |
| 阿里云 KMS 凭据管家 | 未对真实服务验证（无账号）。官方文档固定值示例 + 本地模拟服务 | V3 签名对官方文档示例（RunInstances，2023-10-26T10:22:32Z）算出相同的 Signature；`GetSecretValue` 请求通过模拟服务端独立实现的验签 |
| Presidio 护栏 | **真实容器** `mcr.microsoft.com/presidio-analyzer:latest`（镜像创建于 2026-03-15，arm64）+ `mcr.microsoft.com/presidio-anonymizer:latest` | 经真实网关（`cmd/stllm`）→ 模拟上游：请求中的邮箱、带上下文词的电话、信用卡号在到达上游前被替换为 `<EMAIL_ADDRESS>` / `<PHONE_NUMBER>` / `<CREDIT_CARD>`（上游回显的是替换后的文本），中文与其余内容不变，OpenAI 与 Anthropic 两种入口均如此；停掉 analyzer 后请求被拦截（HTTP 400，`内容安全服务暂不可用`）。另有按环境变量启用的集成测试 `TestPresidioReal`（mask / block / 阈值 / 流式）通过。注意：该版本 analyzer 镜像按默认入口启动时 gunicorn 工作进程卡死（健康检查一直不通过），验证时以 `--no-control-socket` 参数覆盖入口后启动，analyzer 代码与模型未改动 |
| 阿里云内容安全 | 官方文档 + 本地模拟服务 | **未对真实服务验证**。V3 签名复现官方文档示例值；V1 / V3 请求由模拟服务独立验签；拦截 / 阈值 / 拆分 / 失败策略由单元测试覆盖 |
| 腾讯云 TMS | 官方文档 + 本地模拟服务 | **未对真实服务验证**。TC3 签名复现官方“签名方法 v3”页面示例的全部中间值与最终签名；请求由模拟服务独立验签 |
| OpenAI Moderations | 本地模拟服务 | **未对真实服务验证** |
| 语义缓存（Redis 后端） | **真实容器** `redis:7-alpine`（7.4.12）+ 真实 `stllm` 二进制 + 模拟向量模型 | 同一密钥的相似提问命中（`X-Stllm-Cache-Type: semantic`，相似度 0.9258），另一密钥的同一提问未命中，不相似的提问未命中；启动日志报告该 Redis 没有向量检索命令；Redis 中每个分区一个 `stllm:sem:*` 列表。内存后端与租户隔离、阈值行为由网关内的端到端测试覆盖 |
| Google 原生客户端接口（Gemini 请求 → 其他厂商的转换方向） | **真实上游** TokenJet 聚合服务（2026-12-10 08:24 PST / 16:24 UTC），真实 `stllm` 二进制，客户端为 **Google 官方 SDK `google-genai` 3.9.0**（`base_url` 指向网关）。部署：`deepseek-v4.1-flash`、`gemini-3.8-flash`（均经其 OpenAI 兼容端点 `/v1`）、`claude-haiku-5-5`（经其 Anthropic 端点）。共 23 次模型调用 | 三个模型各 6 项全部通过：`generate_content`（文本、`usage_metadata`、`finish_reason`、`model_version`）；`generate_content_stream`（SDK 使用 `?alt=sse`；多块文本，末块带 `finish_reason` 与用量）；工具调用往返（`mode: ANY` 返回 `get_weather({"city":"Paris"})` 且带调用 id，回传 `function_response` 后模型给出含工具结果的回答）；流式工具调用（参数拼装为一个完整的 `functionCall`）；`thinking_config`（`thinking_budget: 1024`、`include_thoughts`）非流式与流式均得到正确答案——DeepSeek 返回了 `thought` part 与 `thoughts_token_count`，Gemini（OpenAI 端点）只返回 `thoughts_token_count`，Claude 两者皆无（上游未返回思考内容，原因未查）。另：`models.list`、`count_tokens`（估算值）、不带 `alt` 的原始 HTTP 请求得到 `application/json` 的 JSON 数组、错误密钥被 SDK 解析为 `ClientError(code=401, status=UNAUTHENTICATED)`；23 条调用日志的 `endpoint` 均为 `generate_content` 且都带 `cost_breakdown`。**未验证**：Gemini 上游的原样转发方向（TokenJet 不开放 Gemini 原生接口）、图片 / 音频输入、`responseSchema`、向量接口 |
| Realtime API（WebSocket 代理） | 模拟上游（`bin/mockllm` 的 Realtime 假服务）+ 真实 `stllm` 二进制，客户端为独立实现的 **Python `websockets` 17.4**（2026-12-10）。**未对真实 OpenAI / Azure Realtime 验证（无账号）** | 8 项全部通过：请求头鉴权、响应计量、客户端 ping 得到 pong、关闭握手（1000）；浏览器子协议鉴权且选中的子协议为 `realtime`；无凭据时升级被 401 拒绝；客户端把 300 KiB 文本消息拆成 19 个分片发送、上游把一条消息拆成 3 帧并夹带 ping、上游 500 KiB 消息，均正确转发；超过上限的客户端消息被以 1009 关闭；上游关闭码 4003 原样到达客户端；二进制消息转发；50 个并发会话。调用日志：56 条会话行、55 条计费行。其余行为（预算切断、密钥吊销、令牌、WebRTC 观察者、空闲 / 最长时长、停机、300 次连接无 goroutine 泄漏、上游异常断开 / 掩码违规）由 `internal/server/realtime_e2e_test.go` 在 `-race` 下覆盖；帧解析器做过约 20 秒的模糊测试 |
| 运行时护栏注册表、工具权限、代码执行拦截、护栏选择 / 豁免 / 执行信息 | 网关内端到端测试（SQLite，含绕过矩阵与“端点 × 护栏来源”矩阵）+ 工具调用流式闸门的模糊测试 + LiteLLM `guardrails` e2e 套件中可在模拟上游运行的 13 个用例（2026-12-10，私有端口） | 13 个用例全部通过（内置内容过滤、工具权限的拦截与放行 ×6、代码执行拦截、护栏执行信息 ×2、团队豁免 ×2、密钥护栏作用于图片编辑、apply_guardrail）。套件共 31 个用例，其余 18 个未运行：Bedrock 护栏 7（需 AWS）、OpenAI Moderation 5 与 Vertex 视频 1（需真实厂商）、`/policies` 2 与 `custom_code` 2（未实现）、上游自行跳过 1（点名不存在的护栏应被拒绝——stllm 返回 400，由自有测试覆盖）。PostgreSQL / MySQL 未运行（调用日志的 `extra` 列迁移只在 SQLite 上执行过） |
| 护栏策略、`custom_code`、Bedrock Guardrails、OpenAI Moderations（环境变量地址）、Realtime 工具权限、提示词管理 | 网关内端到端测试（SQLite）与各包单元测试；Bedrock ApplyGuardrail 与 OpenAI Moderations 只对本仓库的模拟服务（`internal/mockllm/guardrail_fakes.go`：独立实现的 SigV4 验签 + 固定规则；关键词替身）运行；规则语言与提示词模板引擎做了模糊测试（规则语言：最后两轮各 30 秒，FuzzCompile 368,332 次、FuzzRun 105,934 次执行，无崩溃、无被兜底的 panic；另有 2,374 条取自 CPython 3.14 运行 LiteLLM `primitives.py` 的对照用例。提示词模板引擎：FuzzRender 30 秒 433,073 次执行，无崩溃）；LiteLLM `guardrails` e2e 套件全部 31 个用例（2026-12-10，私有端口） | 29 通过、1 失败（Vertex 视频用例，未选入）、1 上游跳过；此前为 16 / 14 / 1。其中 Bedrock 7 个与 Moderation 5 个用例证明的是网关一侧的行为（请求、签名、把判定转成各端点的响应），**不是**真实 Bedrock 护栏或 OpenAI 分类器对这些文本的判定——模拟服务就是按这些用例发送的文本编写的。未对任何真实 AWS / OpenAI 账号验证。Realtime 工具权限只对测试内的脚本化模拟上游运行。PostgreSQL / MySQL 未运行（没有新的表结构，复用 `stllm_docs` 与调用日志的 `extra` 列） |
| Kafka 回调 | **真实容器** `apache/kafka:latest`（Kafka 4.3.1，KRaft 单节点，PLAINTEXT 与 SASL_PLAINTEXT 两个监听器；2026-12-10），用 broker 自带的 `kafka-console-consumer.sh` / `kafka-get-offsets.sh` 在容器内消费核对；真实 `stllm` 二进制 + 模拟上游 + `stllm-bench` | ① 生产者直连（`TestRealBroker`，按环境变量启用）：明文 `acks=all`、gzip + `acks=1`、SASL/PLAIN、SCRAM-SHA-256 + gzip、SCRAM-SHA-512 各 3000 条，控制台消费者读到 15000 条，每组 3000 条各不相同、无重复，key / value（含中文）/ header 与发送的一致，同一 key 始终在同一分区；错误口令（PLAIN 与 SCRAM）与不带凭据连 SASL 监听器均 0 条送达；Java 控制台生产者写入同样的 200 个 key，落在与本实现相同的分区（200 / 200）。② 经网关、压测中重启 broker：24 秒 386,687 个请求（约 1.6 万 RPS），第 6 秒 `docker restart`；两个 Kafka 回调（3 分区主题，明文 + `acks=all` + gzip；2 分区主题，SASL/PLAIN + `acks=1` + 不压缩）各收到 386,687 条：与同时开启的 `file` 回调逐条比对，缺失 0、重复 0、内容不一致 0、key 与请求 ID 不符 0；重发批次分别为 3 与 2 个。③ `docker kill`（SIGKILL）3 秒后 `docker start`：14 秒 257,137 个请求，主题中 257,137 条，缺失 0、重复 0（重发批次 21 / 14 个）。这两轮都没有出现重复——重复只在“已写入但确认丢失”时发生，由单元测试用假 broker 构造并验证“只会重复、不会丢失”。**未验证**：对真实 broker 的 TLS / mTLS 与 SASL over TLS（只在假 broker 上测试）、多 broker 集群的真实 leader 选举（假 broker 上测试了 leader 迁移与整个集群下线再恢复）、`min.insync.replicas` > 1、Redpanda、早于 4.3 的 Kafka 版本 |
| 重排方言与原生适配（Cohere v2、DashScope 原生、watsonx、Replicate、SageMaker；Jina / Voyage / 硅基流动 / 千帆 / Together / 智谱 / TEI 的重排） | **未对任何真实服务验证（没有这些厂商的凭据）**。依据各厂商 API 参考（2026-12-10 抓取，页面见 `internal/convert/rerank.go`、`cohere.go`、`dashscope.go`、`vendors_misc.go` 与 `internal/provider/adapter_more.go` 的注释）实现，并在 `internal/mockllm/vendors.go` 中按同一份参考各写了一个假服务：拒绝文档里没有的字段、缺失的信封与错误的鉴权，用各厂商自己的错误格式回答 | 网关写出的请求被每个假服务接受；11 种重排部署得到同一种响应（同样的排序、`top_n`、文档回填与用量）；对话的非流式 / 流式 / 工具调用 / 流被截断时报错而不是悄悄变短；各厂商的 401 / 429 / 内容审核错误被归到正确类别且不回显密钥；SageMaker 的 SigV4 由假服务端独立实现的验签器校验；watsonx 的 IAM 令牌三次请求只换取一次。假服务与适配出自同一份文档理解，文档理解本身的错误两边都不会发现 |
| 图片生成接口 + 对话 / Messages / Responses / Google 原生回归 | **真实上游** TokenJet 聚合服务（2026-12-10 10:07 PST / 18:07 UTC），由本版本代码构建的真实 `stllm` 二进制；共 12 次调用，全部 200 | `POST /v1/images/generations`（`seedream-5.0-flash`，1 张 1024×1024）：返回 1 个图片 URL，下载得到 75 KB 的 JPEG（1024×1024）；响应头费用 0.2（配置的 `cost_per_image`），调用日志 `endpoint=images`、费用明细 `image_cost: 0.2`。其余 11 次：`/v1/chat/completions`（deepseek-v4.1-flash 非流式 + 流式带用量块、gemini-3.8-flash、经 Anthropic 端点的 claude-haiku-5-5）、`/v1/messages`（claude 非流式 + 流式、deepseek 由 OpenAI 上游桥接）、`/v1/responses`（deepseek 非流式、claude 流式）、`/v1beta/models/…:generateContent`（gemini）与 `:streamGenerateContent?alt=sse`（claude）；模型均按要求回答 “pong”，12 条调用日志全部 `success` 且带费用，密钥消费 0.206279 = 各行费用之和。**未验证**：图片编辑、`b64_json`、`gpt-image-2`、TokenJet 上的重排 / 向量 |
| 视频接口（`/v1/videos`） | **TokenJet 真实服务，1 个任务**（2026-12-10 18:21–18:26 PST / 2026-12-11 02:21–02:26 UTC，`seedance-2.0-mini`，5 秒，1280x720）：经本地网关提交 → 轮询 24 次至 `completed` → `Range: bytes=0-63` 下载得到 206 与 MP4 文件头 → 完整下载 2,530,000 字节 → 计费行 `video-task_…` 写入（按示例单价 0.2 元/秒计 1 元；该单价是测试配置里随手填的，不是 TokenJet 的真实价格）。另有网关内端到端测试（模拟上游） | TokenJet 的任务对象不回显 `seconds` / `size`，也不带 `object` 字段（创建时），计费时长取自请求值；`size` 传 `854x480`、`480p` 等 6 种写法均被上游以 `plugin usage enum is not an allowed value` 拒绝（未扣费），只验证了 `1280x720`。remix / edits / extensions、multipart 的 `input_reference`、删除、列表（TokenJet 文档未列出这些接口）**只在模拟上游上测试过** |
| 向量库、微调、Assistants、容器、审核、OCR、搜索、图片变体、语音翻译、`/v1/responses/compact` | 网关内端到端测试 + 模拟上游（`internal/mockllm/objects.go`，按 OpenAI / Mistral / Perplexity 的 API 参考编写；检索是对已上传文件内容的关键词匹配，不是向量检索）；LiteLLM e2e 中向量库 3 例、审核 2 例、容器 1 例在模拟上游上通过（私有端口，见 `conformance/README.md`） | **未对任何真实厂商验证（无 OpenAI / Azure / Mistral / Perplexity 账号）**。Azure 上的 Assistants 路径（`/openai/assistants?api-version=`）按文档实现 |
| 归属索引的 `meta` 列（迁移版本 8） | 存储套件在 SQLite、PostgreSQL 16、MySQL 8 上运行（2026-12-10，Docker 临时容器），含从旧版本升级 | 三种数据库均通过 |
| 网关托管向量库的后端（`internal/vectordb`） | **真实容器**（2026-12-11，均为临时容器、测试后删除）：`opensearchproject/opensearch:2.19.1`（关闭安全插件）、`docker.elastic.co/elasticsearch/elasticsearch:8.17.0`（开启安全，HTTP 不加密，分别用 `elastic` 用户的 Basic 认证与 `POST /_security/api_key` 生成的 API Key）、`milvusdb/milvus:v2.5.4` standalone（内嵌 etcd、本地存储；先无认证、再以 `authorizationEnabled: true` 重启用 `root:Milvus` 令牌）、`pgvector/pgvector:pg16`（扩展版本 1.0.0）。存储契约套件 `internal/vectordb/suite_test.go` + 经网关的端到端测试 `internal/server/vs_real_e2e_test.go`（`STLLM_TEST_OPENSEARCH_URL` 等环境变量开启），向量来自模拟上游的 64 维向量模型 | 四种后端全部通过：建索引（重复调用幂等；以另一维度打开同一索引被识别为维度不一致）、写入（相同块覆盖）、两个租户 / 两个库在同一索引中互不可见、最佳匹配的分数在 0.98–1.0（OpenSearch / ES 的 `(1+cos)/2` 已换算回余弦）、第二名分数与理论值 1/√1.09 相差 < 0.01、9 种属性过滤与带引号的注入尝试（按字面值匹配，0 条命中）、按文件 / 按库删除不影响其他租户与其他库、无范围的检索与删除被拒绝；经网关：配置文件后端 → 建库 → `/v1/files` 上传 → 导入（中文，切块 100 / 重叠 10）→ 检索、过滤、复合过滤、跨租户 404、对话中的检索注入、删文件后检索为空、删库。错误凭据时：ES 返回 401 `security_exception`、Milvus 返回 `code 1800 user hasn't authenticated` |
| 网关托管向量库、RAG、`/v1/rag/*`、`/vector_store/*`、控制台“向量库”页 | 网关内端到端测试（内存后端 + 模拟上游）；控制台在 headless Chrome（`chrome-devtools-axi`）中对真实 `stllm` 二进制 + 模拟上游 + 真实 OpenSearch / pgvector 容器操作 | 控制台：后端列表、测试连接（“连接正常，索引已就绪（34 ms）”）、用表单注册 pgvector 后端（数据库文件中搜不到明文密码）、为团队建库、文件导入状态、检索测试返回命中的块与相似度 0.534；“任务与对象”页显示评测与技能 |
| 评测（`/v1/evals`）、技能（`/v1/skills`） | **只对本仓库的模拟服务验证**（`internal/mockllm/evals_skills.go`，按 OpenAI Evals API 参考与 Anthropic Skills API 文档编写）。**未对真实 OpenAI / Anthropic 验证（无账号）** | 网关侧的模型权限、账号与数据源规则、租户隔离、只计一次的计费、技能路径保留与 `container.skills` 固定账号均由端到端测试覆盖；上游真实的对象形状、run 状态机、`per_model_usage` 的模型名格式未经实测 |
| Realtime 翻译会话 | 模拟上游（`internal/mockllm/realtime_translation.go`，按 OpenAI 的 API 参考编写）。**未对真实 OpenAI / Azure 验证（无账号）** | 见“已知限制”中 Realtime 一条 |

## 厂商矩阵

下表由代码生成（`internal/preset` 与适配注册表；`go test ./internal/server -run TestReadmeProviderMatrix` 校验它与代码一致）。读法：

- **线路格式**：网关发给上游的协议。`openai` / `anthropic` / `azure` / `gemini` / `bedrock` 是五种基础格式，加粗的是在 `openai` 流水线之上的原生适配
- **网关可转发的接口**：网关代码允许把哪些接口的请求发往这种预置（OpenAI 兼容预置一律列出全部 OpenAI 路径——厂商账号是否真的提供某个接口，网关并不知道）；能对话的部署同时可被 `/v1/messages`、`/v1/chat/completions`、`generateContent` 三种客户端格式使用
- **默认地址的依据**：三个证据等级之一，链接指向读到该地址的官方页面。`probed` = `tools/provider-probe` 向这个地址发出一个带无效密钥的请求，厂商以鉴权错误拒绝（端点存在、协议相符；**不**代表任何模型可用，也不代表真实密钥能通过）；`docs` = 地址只有官方文档页为证，探测未能确认；`unverified` = 两者皆无。等级由 `internal/preset/probe_results.json` 在启动时推导，不是手写的：改了地址而没有重新探测的预置会自动退回 `docs`。`GET /providers` 的 `evidence` 字段是同一个值
- **适配的验证**：没有任何一个预置用真实凭据调用过对应厂商（唯一的真实上游证据是 TokenJet 聚合服务，经 `custom` / `custom_anthropic` 接入，见上表）。探测只说明“地址对、协议对”，请求体 / 响应体的转换仍只在模拟上游上验证

下面的汇总同样由代码生成（`go test ./internal/preset -run TestReadmeProviderSummary` 校验）：

<!-- provider-summary:begin (generated: STLLM_UPDATE_README=1 go test ./internal/preset -run TestReadmeProviderSummary) -->
**默认地址的证据（共 151 个预置）**

| 证据等级 | 预置数 | 含义 |
|---|---|---|
| `probed` | 127 | 探测工具向该地址发出一个带无效密钥的请求，厂商以鉴权错误拒绝：端点存在且协议相符（不代表任何模型或真实密钥可用） |
| `docs` | 7 | 地址读自所链接的官方文档页，探测未能确认（未探测、不可达，或返回的不是鉴权错误） |
| `unverified` | 0 | 既无探测结果也无官方文档页支持 |
| （无默认地址） | 17 | 地址因账号 / 部署而异，需填写 `api_base` |

探测结果文件 `internal/preset/probe_results.json`：provider-probe 1.0.0 生成于 2026-12-11T02:29:29Z（UTC）/ 2026-12-10T18:29:29-08:00 (PST)（本地）；共 130 行：`auth_rejected` 127、`not_found` 0、`unreachable` 0、`other` 3；另有 21 个预置未探测（无默认地址、回环 / 私有地址，或原生适配没有免凭据的探测请求）。工具对每个预置只发一个 HTTP 请求（不重试、不跟随重定向；请求之前的 TCP + TLS 握手最多尝试 3 次，握手失败时没有请求发出），结果只代表各行 `probed_at_utc` 那一刻、从运行工具的那台机器看到的情况；有 22 行带 `previous_class`，即同一地址更早一次探测得到的是另一个分类；`probed` 等级在启动时由该文件推导，地址改动后未重新探测的预置会自动退回 `docs`。重新生成：`go run ./tools/provider-probe`。

探测未得到鉴权错误的预置：

| 预置名 | 探测分类 | HTTP 状态 | 判定依据 / 响应开头 | 证据等级 |
|---|---|---|---|---|
| `cohere` | `other` | 403 | status 403 with an HTML body (gateway / WAF page, not the API)：`<!doctype html><meta charset="utf-8"><meta name=viewport content="width=device-width, initial-scale=1"><title>403</title` | `docs` |
| `cohere_compat` | `other` | 403 | status 403 with an HTML body (gateway / WAF page, not the API)：`<!doctype html><meta charset="utf-8"><meta name=viewport content="width=device-width, initial-scale=1"><title>403</title` | `docs` |
| `nvidia_nim` | `other` | 410 | status 410：`{"type":"about:blank","title":"Gone","status":410,"detail":"The model 'meta/llama-3.3-70b-instruct' has reached its end ` | `docs` |

文档页由 JavaScript 渲染、地址经抓取工具读到而未能用普通 HTTP 请求在页面中复现的预置（10 个）：`baichuan`、`byteplus`、`cmecloud`、`cohere_compat`、`huawei_maas`、`huawei_maas_intl`、`hunyuan`、`paratera`、`tencent_lkeap`、`tencent_tokenhub_intl`。

**LiteLLM 厂商名的覆盖（`internal/preset/litellm_providers.json`，LiteLLM commit `7c04b09b0591`，2026-12-10；共 249 个名称）**

| 处理方式 | 名称数 | 说明 |
|---|---|---|
| `preset` | 105 | 解析为 OpenAI 兼容预置（同名或别名），`model: <LiteLLM 名>/<模型>` 无需改写 |
| `native_adapter` | 17 | 解析为原生线路格式 / 原生适配的预置（Anthropic、Azure、Gemini / Vertex、Bedrock、Cohere、Replicate、watsonx、SageMaker） |
| `passthrough` | 24 | 没有专属预置：名称解析为 `custom`，必须自行填写 `api_base`（LiteLLM 记录的地址见该文件，stllm 未核实或核实未通过） |
| `gateway_feature` | 2 | 不是厂商，而是 stllm 以同名功能实现的 LiteLLM 伪厂商（`auto_router`、`dotprompt`），不经过预置 |
| `unsupported` | 101 | 不支持，原因见下 |

解析到的预置没有默认地址（地址由区域 / 项目推导，或须填写 `api_base`）的名称有 21 个：`azure`、`azure_ai`、`azure_text`、`bedrock`、`bedrock_converse`、`cloudflare`、`databricks`、`hosted_vllm`、`infinity`、`sagemaker`、`sagemaker_chat`、`snowflake`、`vertex_ai`、`vertex_ai-anthropic_models`、`vertex_ai-embedding-models`、`vertex_ai-language-models`、`vertex_ai-text-models`、`vertex_ai_beta`、`vllm`、`watsonx`、`xinference`。

名称可以解析、但 stllm 预置的默认主机与 LiteLLM 的默认主机不同的有 8 个（密钥可能属于另一区域，迁移时请核对或显式填写 `api_base`，各自的说明见该文件的 `note`）：`apertis`→`apertis`、`huawei_maas`→`huawei_maas`、`minimax`→`minimax`、`moonshot`→`moonshot`、`nano-gpt`→`nanogpt`、`nanogpt`→`nanogpt`、`nebius`→`nebius`、`tencent`→`hunyuan`。

仅透传的 24 个名称：`aiohttp_openai`、`amazon_nova`、`bedrock_mantle`、`charity_engine`、`clarifai`、`codestral`、`custom_openai`、`datarobot`、`gdc`、`gmi`、`heroku`、`lemonade`、`litellm_proxy`、`llamagate`、`maritalk`、`meta_llama`、`oobabooga`、`openai_like`、`pinstripes`、`tensormesh`、`text-completion-codestral`、`v0`、`vispark`、`zerogpu`。

| 不支持的原因 | 名称数 | LiteLLM 名称 |
|---|---|---|
| 搜索 / 抓取类 API, 不是模型推理接口 | 20 | `apiserpent` `bing_grounding` `brave` `dataforseo` `duckduckgo` `exa_ai` `fastcrw` `firecrawl` `google_pse` `linkup` `nimble` `parallel_ai` `searchapi` `searxng` `seltz` `serper` `tavily` `tinyfish` `webiq` `you_com` |
| 智能体平台 / 智能体协议, 不是模型推理接口 | 13 | `a2a` `a2a_agent` `agentcore` `azure_ai/agents` `databricks_agent` `langflow` `langgraph` `litellm_agent` `manus` `microsoft_365_copilot` `pydantic_ai_agents` `ragflow` `vertex_ai/agent_engine` |
| 语音专用的原生接口 (TTS / STT), 未做适配 | 10 | `aws_polly` `azure_speech` `deepgram` `elevenlabs` `gnani` `gradium` `nvidia_riva` `soniox` `transcribe` `zoom_ai` |
| Vertex AI 上 Gemini / Claude 之外的合作伙伴模型 (价格表分类名), vertex_ai 预置未覆盖 | 9 | `vertex_ai-ai21_models` `vertex_ai-deepseek_models` `vertex_ai-llama_models` `vertex_ai-minimax_models` `vertex_ai-mistral_models` `vertex_ai-moonshot_models` `vertex_ai-openai_models` `vertex_ai-qwen_models` `vertex_ai-zai_models` |
| 图像 / 视频专用的原生接口, 未做适配 | 7 | `black_forest_labs` `fal_ai` `recraft` `runwayml` `stability` `topaz` `vertex_ai-video-models` |
| 厂商自有协议 (非 OpenAI 兼容), 未做适配 | 6 | `bytez` `nlp_cloud` `petals` `predibase` `sap` `triton` |
| 向量数据库 / 向量存储后端, 不是模型推理接口 | 6 | `milvus` `mongodb` `opensearch` `pg_vector` `s3_vectors` `valkey` |
| LiteLLM 的 decisions (System One) 类厂商, 不是对话接口 | 5 | `bespoke` `eu_jev` `laya` `nace` `typesafe` |
| 订阅 / OAuth 账号类接入 (需要设备登录或会话头), 不是 API Key 服务 | 4 | `chatgpt` `cursor` `github_copilot` `opencode_go` |
| LiteLLM 内部的路由 / 提示词管理伪厂商, 没有上游可接 | 3 | `humanloop` `langfuse` `strands_decider` |
| OCR / 文档解析专用接口, 未做适配 | 3 | `aws_textract` `azure_ai/doc-intelligence` `reducto` |
| 服务已下线 | 3 | `anyscale` `github` `lambda_ai` |
| 代码沙箱服务, 不是模型推理接口 | 2 | `e2b` `opensandbox` |
| 服务疑似下线 (无官方公告) | 2 | `empower` `galadriel` |
| Anthropic 旧版 Text Completions (/v1/complete), 未做; 请用 anthropic/ (Messages) | 1 | `anthropic_text` |
| LiteLLM 的 custom 指用户注册的 Python CustomLLM 处理器, 无法迁移 | 1 | `custom` |
| SageMaker 上 Nova 的专用载荷, sagemaker 适配未覆盖 | 1 | `sagemaker_nova` |
| watsonx 旧版文本生成接口 (/ml/v1/text/generation), watsonx 适配只做对话与向量 | 1 | `watsonx_text` |
| 官方文档中没有 OpenAI 兼容的对话接口 (Devin API 是会话 / 智能体管理接口) | 1 | `cognition` |
| 提示词压缩 / 抽取专用接口, 不是对话接口 | 1 | `scaledown` |
| 需要 OAuth 换取 30 分钟有效的访问令牌 (静态 Bearer 密钥不可用), 且证书由俄罗斯国家 CA 签发; 未做适配 | 1 | `gigachat` |
| 需要 OCI 请求签名, 未做适配 | 1 | `oci` |
<!-- provider-summary:end -->

<!-- provider-matrix:begin (generated: STLLM_UPDATE_README=1 go test ./internal/server -run TestReadmeProviderMatrix) -->
| 预置名 | 厂商 | 区域 | 线路格式 | 默认 api_base | 网关可转发的接口 | 重排方言 | 默认地址的依据 | 适配的验证 |
|---|---|---|---|---|---|---|---|---|
| `abliteration` | Abliteration.ai | 境外 | openai | `https://api.abliteration.ai/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://docs.abliteration.ai/quickstart) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `ai21` | AI21 | 境外 | openai | `https://api.ai21.com/studio/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://docs.ai21.com/reference/jamba-1-6-api-ref) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `ai302` | 302.AI | 境外 | openai | `https://api.302.ai/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://doc.302.ai/147522039e0.md) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `aiand` | AI& (aiand) | 境外 | openai | `https://api.aiand.com/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://docs.aiand.com) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `aihubmix` | AIHubMix | 境外 | openai | `https://aihubmix.com/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://docs.aihubmix.com/en/quick-start) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `aiml` | AI/ML API | 境外 | openai | `https://api.aimlapi.com/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://docs.aimlapi.com/quickstart/setting-up) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `aistudio` | 百度 AI Studio 星河 | 境内 | openai | `https://aistudio.baidu.com/llm/lmapi/v3` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://ai.baidu.com/ai-doc/AISTUDIO/rm344erns) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `anthropic` | Anthropic Claude | 境外 | anthropic | `https://api.anthropic.com` | chat generate_content messages | — | [`probed` 探测通过](https://docs.anthropic.com/en/api/messages) | 通用 Anthropic 格式代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `apertis` | Apertis (Stima) | 境外 | openai | `https://api.apertis.ai/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://docs.apertis.ai/getting-started/quick-start/) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `assemblyai` | AssemblyAI LLM Gateway | 境外 | openai | `https://llm-gateway.assemblyai.com/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://www.assemblyai.com/docs/llm-gateway/quickstart) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `azure` | Azure OpenAI | 境外 | azure | 需填写 api_base | chat completions embeddings generate_content images messages rerank responses speech transcriptions | — | —（无默认地址） | 模拟上游（未调用真实服务） |
| `azure_ai` | Azure AI Foundry (OpenAI v1 路由) | 境外 | openai | 需填写 api_base | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [—（无默认地址）](https://learn.microsoft.com/en-us/azure/foundry/foundry-models/concepts/endpoints) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `baichuan` | 百川智能 | 境内 | openai | `https://api.baichuan-ai.com/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://platform.baichuan-ai.com/docs-v2/api) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `baseten` | Baseten Model APIs | 境外 | openai | `https://inference.baseten.co/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://docs.baseten.co/development/model-apis/overview) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `bedrock` | AWS Bedrock (Converse / InvokeModel) | 境外 | bedrock | 由区域 / 项目推导 | chat embeddings generate_content messages | — | —（无默认地址） | 模拟上游（未调用真实服务） |
| `byteplus` | BytePlus ModelArk (火山方舟国际站) | 境外 | openai | `https://ark.ap-southeast.bytepluses.com/api/v3` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://docs.byteplus.com/en/docs/ModelArk/1298459) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `cerebras` | Cerebras | 境外 | openai | `https://api.cerebras.ai/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://inference-docs.cerebras.ai/api-reference/chat-completions) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `chutes` | Chutes | 境外 | openai | `https://llm.chutes.ai/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://chutes.ai/agents) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `clf_ai_gateway` | CLF AI Gateway | 境外 | openai | `https://api.clfaigateway.dev/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://clfaigateway.dev/docs) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `cloudflare` | Cloudflare Workers AI (OpenAI 兼容) | 境外 | openai | 需填写 api_base | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [—（无默认地址）](https://developers.cloudflare.com/workers-ai/configuration/open-ai-compatibility/) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `cmecloud` | 移动云 MoMA 模型服务平台 | 境内 | openai | `https://moma.cmecloud.cn/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://ecloud.10086.cn/op-help-center/doc/article/99330) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `cohere` | Cohere (v2 原生接口) | 境外 | **cohere**（原生适配） | `https://api.cohere.com/v2` | chat embeddings generate_content messages rerank | cohere | [`docs` 仅官方文档](https://docs.cohere.com/reference/chat) | 官方文档 + 模拟上游（未调用真实服务） |
| `cohere_compat` | Cohere (OpenAI 兼容接口) | 境外 | openai | `https://api.cohere.ai/compatibility/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`docs` 仅官方文档](https://docs.cohere.com/docs/compatibility-api) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `cometapi` | CometAPI | 境外 | openai | `https://api.cometapi.com/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://apidoc.cometapi.com/) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `compactifai` | CompactifAI (Multiverse Computing) | 境外 | openai | `https://api.compactif.ai/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://docs.compactif.ai/) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `coralbricks` | Coral Bricks | 境外 | openai | `https://inference.coralbricks.ai/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://www.coralbricks.ai/docs/getting-started) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `coreshub` | 基石智算 CoresHub | 境内 | openai | `https://openapi.coreshub.cn/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://docs.coreshub.cn/console/big_model_server/api_key/api_list/api_intro/) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `cortecs` | Cortecs | 境外 | openai | `https://api.cortecs.ai/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://docs.cortecs.ai/api/api-compatibility.md) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `crusoe` | Crusoe | 境外 | openai | `https://api.inference.crusoecloud.com/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://docs.crusoe.ai/quickstart/getting-started-with-serverless-inference) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `ctyun` | 天翼云 息壤 / 星辰 TokenHub | 境内 | openai | `https://ai.ctaigw.cn/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://www.ctyun.cn/document/11061839/11062312) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `custom` | 自定义 OpenAI 兼容 | 私有 | openai | 需填写 api_base | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | —（无默认地址） | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `custom_anthropic` | 自定义 Anthropic 兼容 | 私有 | anthropic | 需填写 api_base | chat generate_content messages | — | —（无默认地址） | 通用 Anthropic 格式代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `darkbloom` | Darkbloom | 境外 | openai | `https://api.darkbloom.dev/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://docs.darkbloom.dev/quickstart-consumer.md) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `dashscope` | 阿里云百炼 / 通义千问 | 境内 | openai | `https://dashscope.aliyuncs.com/compatible-mode/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | dashscope | [`probed` 探测通过](https://help.aliyun.com/zh/model-studio/base-url) | 对话同通用 OpenAI 兼容路径；重排方言：官方文档 + 模拟上游 |
| `dashscope_anthropic` | 阿里云百炼 (Anthropic 兼容) | 境内 | anthropic | `https://dashscope.aliyuncs.com/apps/anthropic` | chat generate_content messages | — | [`probed` 探测通过](https://help.aliyun.com/zh/model-studio/anthropic-api-messages) | 通用 Anthropic 格式代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `dashscope_intl` | 阿里云百炼 国际站 (新加坡) | 境外 | openai | `https://dashscope-intl.aliyuncs.com/compatible-mode/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | dashscope | [`probed` 探测通过](https://help.aliyun.com/zh/model-studio/base-url) | 对话同通用 OpenAI 兼容路径；重排方言：官方文档 + 模拟上游 |
| `dashscope_native` | 阿里云百炼 DashScope 原生接口 | 境内 | **dashscope**（原生适配） | `https://dashscope.aliyuncs.com/api/v1` | chat embeddings generate_content messages rerank | dashscope | [`probed` 探测通过](https://help.aliyun.com/zh/model-studio/qwen-api-via-dashscope) | 官方文档 + 模拟上游（未调用真实服务） |
| `dashscope_us` | 阿里云百炼 美国 (弗吉尼亚) | 境外 | openai | `https://dashscope-us.aliyuncs.com/compatible-mode/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | dashscope | [`probed` 探测通过](https://help.aliyun.com/zh/model-studio/base-url) | 对话同通用 OpenAI 兼容路径；重排方言：官方文档 + 模拟上游 |
| `databricks` | Databricks (OpenAI 兼容) | 境外 | openai | 需填写 api_base | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [—（无默认地址）](https://docs.databricks.com/aws/en/machine-learning/model-serving/query-chat-models) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `deepinfra` | DeepInfra | 境外 | openai | `https://api.deepinfra.com/v1/openai` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://docs.deepinfra.com/chat/overview) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `deepseek` | DeepSeek | 境内 | openai | `https://api.deepseek.com` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://api-docs.deepseek.com/) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `deepseek_anthropic` | DeepSeek (Anthropic 兼容) | 境内 | anthropic | `https://api.deepseek.com/anthropic` | chat generate_content messages | — | [`probed` 探测通过](https://api-docs.deepseek.com/guides/anthropic_api) | 通用 Anthropic 格式代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `digitalocean` | DigitalOcean serverless inference | 境外 | openai | `https://inference.do-ai.run/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://docs.digitalocean.com/products/inference/how-to/si-endpoints/index.html.md) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `docker_model_runner` | Docker Model Runner | 私有 | openai | `http://127.0.0.1:12434/engines/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`docs` 仅官方文档](https://docs.docker.com/ai/model-runner/api-reference/) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `edenai` | Eden AI | 境外 | openai | `https://api.edenai.run/v3` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://www.edenai.co/docs/v3/quickstart/first-llm-call.md) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `empiriolabs` | Empirio Labs | 境外 | openai | `https://api.empiriolabs.ai/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://docs.empiriolabs.ai/getting-started) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `featherless` | Featherless AI | 境外 | openai | `https://api.featherless.ai/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://featherless.ai/docs/api-overview-and-common-options) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `fireworks` | Fireworks AI | 境外 | openai | `https://api.fireworks.ai/inference/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://docs.fireworks.ai/getting-started/quickstart) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `friendliai` | FriendliAI (serverless) | 境外 | openai | `https://api.friendli.ai/serverless/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://friendli.ai/docs/guides/openai-compatibility) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `gemini` | Google Gemini (OpenAI 兼容) | 境外 | openai | `https://generativelanguage.googleapis.com/v1beta/openai` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://ai.google.dev/gemini-api/docs/openai) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `gemini_native` | Google Gemini (原生 generateContent) | 境外 | gemini | `https://generativelanguage.googleapis.com/v1beta` | chat embeddings generate_content messages | — | [`probed` 探测通过](https://ai.google.dev/api/generate-content) | 模拟上游（未调用真实服务） |
| `gitee_ai` | Gitee AI 模力方舟 | 境内 | openai | `https://api.moark.com/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://moark.com/docs/products/apis/images-vision/text2image) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `groq` | Groq | 境外 | openai | `https://api.groq.com/openai/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://console.groq.com/docs/openai) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `helicone` | Helicone AI Gateway | 境外 | openai | `https://ai-gateway.helicone.ai` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://docs.helicone.ai/getting-started/quick-start) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `hostinger_router` | Hostinger AI Router | 境外 | openai | `https://router.hostinger.com/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://www.hostinger.com/support/what-is-hostinger-ai-router-and-how-to-get-started/) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `huawei_maas` | 华为云 ModelArts Studio (MaaS) | 境内 | openai | `https://api.modelarts-maas.com/openai/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://support.huaweicloud.com/model-call-maas/model-call-021.html) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `huawei_maas_intl` | Huawei Cloud MaaS (CN-Hong Kong) | 境外 | openai | `https://api-ap-southeast-1.modelarts-maas.com/openai/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://support.huaweicloud.com/intl/en-us/model-call-maas/model-call-021.html) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `huggingface` | Hugging Face Inference Providers | 境外 | openai | `https://router.huggingface.co/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://huggingface.co/docs/inference-providers/index) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `hunyuan` | 腾讯混元 | 境内 | openai | `https://api.hunyuan.cloud.tencent.com/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://cloud.tencent.com/document/product/1729/111007) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `hyperbolic` | Hyperbolic | 境外 | openai | `https://api.hyperbolic.ai/inference/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://hyperbolic.ai/docs/inference/quickstart) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `inception` | Inception Labs | 境外 | openai | `https://api.inceptionlabs.ai/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://docs.inceptionlabs.ai/get-started/get-started) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `inference_net` | Inference.net | 境外 | openai | `https://api.inference.net/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://inference.net/docs/api/quickstart/) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `inferenceapis` | InferenceAPIs | 境外 | openai | `https://api.inferenceapis.com/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://inferenceapis.com/) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `infini` | 无问芯穹 GenStudio | 境内 | openai | `https://cloud.infini-ai.com/maas/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://docs.infini-ai.com/) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `infinity` | Infinity (embeddings / rerank) | 私有 | openai | 需填写 api_base | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | —（无默认地址） | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `jdcloud` | 京东云 JoyAgent (言犀) 模型接口 | 境内 | openai | `https://agentrs.jd.com/api/saas/openai-u/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://docs.jdcloud.com/cn/agents/openaichat) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `jina_ai` | Jina AI | 境外 | openai | `https://api.jina.ai/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | jina | [`probed` 探测通过](https://api.jina.ai/openapi.json) | 对话同通用 OpenAI 兼容路径；重排方言：官方文档 + 模拟上游 |
| `ksyun` | 金山云 星流 | 境内 | openai | `https://kspmas.ksyun.com/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://docs.ksyun.com/documents/45802?type=3) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `kyma` | Kyma API | 境外 | openai | `https://kymaapi.com/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://docs.kymaapi.com/introduction) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `libertai` | LibertAI | 境外 | openai | `https://api.libertai.io/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://docs.libertai.io/quickstart.html) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `lingyi` | 零一万物 (开放平台已停止服务) | 境内 | openai | 需填写 api_base | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [—（无默认地址）](https://platform.lingyiwanwu.com/) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `llamacpp` | llama.cpp server | 私有 | openai | 需填写 api_base | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | —（无默认地址） | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `llamafile` | llamafile | 私有 | openai | `http://127.0.0.1:8080/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`docs` 仅官方文档](https://docs.mozilla.ai/llamafile/getting-started/quickstart) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `lm_studio` | LM Studio | 私有 | openai | `http://127.0.0.1:1234/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`docs` 仅官方文档](https://lmstudio.ai/docs/developer/openai-compat) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `lyceum` | Lyceum | 境外 | openai | `https://api.lyceum.technology/openai/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://docs.lyceum.technology/docs/inference/serverless.md) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `meta` | Meta Model API | 境外 | openai | `https://api.meta.ai/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://dev.meta.ai/docs/quickstart) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `minimax` | MiniMax | 境内 | openai | `https://api.minimax.cn/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://platform.minimax.cn/docs/api-reference/text-openai-api) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `minimax_anthropic` | MiniMax (Anthropic 兼容) | 境内 | anthropic | `https://api.minimax.cn/anthropic` | chat generate_content messages | — | [`probed` 探测通过](https://platform.minimax.cn/docs/api-reference/text-anthropic-api) | 通用 Anthropic 格式代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `minimax_intl` | MiniMax (international) | 境外 | openai | `https://api.minimax.io/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://platform.minimax.io/docs/api-reference/text-openai-api) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `mistral` | Mistral | 境外 | openai | `https://api.mistral.ai/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://docs.mistral.ai/api/endpoint/chat) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `modelscope` | ModelScope 魔搭 API-Inference | 境内 | openai | `https://api-inference.modelscope.cn/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://www.modelscope.cn/docs/model-service/API-Inference/intro.md) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `modelverse` | 优云智算 UCloud ModelVerse | 境外 | openai | `https://api.modelverse.cn/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://astraflow.ucloud.cn/docs/modelverse/api_doc/common/certificate) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `moonshot` | 月之暗面 Kimi | 境内 | openai | `https://api.moonshot.cn/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://platform.kimi.com/docs/guide/start-using-kimi-api) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `moonshot_intl` | Moonshot AI (international) | 境外 | openai | `https://api.moonshot.ai/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://platform.kimi.ai/docs/guide/start-using-kimi-api) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `morph` | Morph | 境外 | openai | `https://api.morphllm.com/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://docs.morphllm.com/quickstart) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `nadir` | Nadir | 境外 | openai | `https://api.getnadir.com/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://getnadir.com/docs/quickstart/) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `nanogpt` | NanoGPT | 境外 | openai | `https://api.nano-gpt.com/api/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://docs.nano-gpt.com/quickstart) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `nebius` | Nebius Token Factory | 境外 | openai | `https://api.tokenfactory.nebius.com/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://docs.tokenfactory.nebius.com/quickstart) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `neosantara` | Neosantara | 境外 | openai | `https://api.neosantara.xyz/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://docs.neosantara.xyz) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `novita` | Novita AI | 境外 | openai | `https://api.novita.ai/openai/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://docs.novita.ai/guides/llm-api) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `nscale` | Nscale | 境外 | openai | `https://inference.api.nscale.com/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://docs.nscale.com/api-reference/inference/create-a-chat-completion) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `nvidia_nim` | NVIDIA NIM (API Catalog) | 境外 | openai | `https://integrate.api.nvidia.com/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`docs` 仅官方文档](https://docs.api.nvidia.com/nim/reference/meta-llama-3_3-70b-instruct-infer) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `ollama` | Ollama | 私有 | openai | `http://127.0.0.1:11434/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`docs` 仅官方文档](https://docs.ollama.com/api/openai-compatibility) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `openai` | OpenAI | 境外 | openai | `https://api.openai.com/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://developers.openai.com/api/reference/resources/chat/subresources/completions/methods/create) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `openinfer` | OpenInfer Cloud | 境外 | openai | `https://api.openinfer.ai/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://console.openinfer.ai/docs/getting-started/overview) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `openrouter` | OpenRouter | 境外 | openai | `https://openrouter.ai/api/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://openrouter.ai/docs/quickstart) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `ovhcloud` | OVHcloud AI Endpoints | 境外 | openai | `https://oai.endpoints.kepler.ai.cloud.ovh.net/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://docs.ovhcloud.com/en/guides/public-cloud/ai-machine-learning/ai-endpoints-function-calling) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `parasail` | Parasail | 境外 | openai | `https://api.parasail.io/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://docs.parasail.io/parasail-docs/quickstart/serverless) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `paratera` | 并行智算云 大模型平台 | 境内 | openai | `https://llmapi.paratera.com/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://ai.paratera.com/document/llm/api/assistance/Chatbox) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `perplexity` | Perplexity | 境外 | openai | `https://api.perplexity.ai` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://docs.perplexity.ai/guides/chat-completions-guide) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `perplexity_orchestrator` | Perplexity Orchestrator | 境外 | openai | `https://api.perplexity.ai/orchestrator/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://docs.perplexity.ai/docs/orchestrator/quickstart.md) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `poe` | Poe | 境外 | openai | `https://api.poe.com/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://creator.poe.com/docs/external-applications/openai-compatible-api) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `ppio` | PPIO | 境外 | openai | `https://api.ppio.com/openai/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://ppio.com/docs/model/llm) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `prism` | Prism inference | 境外 | openai | `https://api.prisminference.com/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://docs.prisminference.com/quickstart) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `publicai` | Public AI | 境外 | openai | `https://api.publicai.co/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://platform.publicai.co/docs) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `qianfan` | 百度千帆 / 文心 | 境内 | openai | `https://qianfan.baidubce.com/v2` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | qianfan | [`probed` 探测通过](https://cloud.baidu.com/doc/qianfan-api/s/3m7of64lb) | 对话同通用 OpenAI 兼容路径；重排方言：官方文档 + 模拟上游 |
| `qihoo360` | 360 智脑 | 境内 | openai | `https://api.360.cn/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://ai.360.com/docs/413291997e0) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `qiniu` | 七牛云 AI 大模型推理 | 境外 | openai | `https://api.qnaigc.com/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://developer.qiniu.com/aitokenapi/13379/real-time-ai-interface-api) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `refuseless` | Refuseless | 境外 | openai | `https://api.refuseless.com/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://docs.refuseless.com/) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `reka` | Reka AI | 境外 | openai | `https://api.reka.ai/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://docs.reka.ai/overview) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `replicate` | Replicate | 境外 | **replicate**（原生适配） | `https://api.replicate.com/v1` | chat generate_content messages | — | [`probed` 探测通过](https://api.replicate.com/openapi.json) | 官方文档 + 模拟上游（未调用真实服务） |
| `resetdata` | ResetData | 境外 | openai | `https://api.resetdata.ai/api/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://docs.resetdata.ai/get-started/quickstart/) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `sagemaker` | Amazon SageMaker (InvokeEndpoint) | 境外 | **sagemaker**（原生适配） | 由区域 / 项目推导 | chat generate_content messages | — | [—（无默认地址）](https://docs.aws.amazon.com/sagemaker/latest/APIReference/API_runtime_InvokeEndpoint.html) | 官方文档 + 模拟上游（未调用真实服务） |
| `sail` | Sail Research | 境外 | openai | `https://api.sailresearch.com/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://docs.sailresearch.com/) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `sambanova` | SambaNova Cloud | 境外 | openai | `https://api.sambanova.ai/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://docs.sambanova.ai/docs/en/get-started/api-keys-urls.md) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `sarvam` | Sarvam AI | 境外 | openai | `https://api.sarvam.ai/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://docs.sarvam.ai/api-reference/chat/chat-completions-v1) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `scaleway` | Scaleway Generative APIs | 境外 | openai | `https://api.scaleway.ai/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://github.com/scaleway/docs-content/blob/main/pages/generative-apis/quickstart.mdx) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `scx_ai` | SCX.ai | 境外 | openai | `https://api.scx.ai/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://scx.ai) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `sensenova` | 商汤日日新 | 境内 | openai | `https://api.sensenova.cn/compatible-mode/v2` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://www.sensecore.cn/help/docs/model-as-a-service/nova/overview/compatible-mode) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `siliconflow` | 硅基流动 | 境内 | openai | `https://api.siliconflow.cn/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | siliconflow | [`probed` 探测通过](https://docs.siliconflow.cn/cn/api-reference/chat-completions/chat-completions) | 对话同通用 OpenAI 兼容路径；重排方言：官方文档 + 模拟上游 |
| `siliconflow_intl` | SiliconFlow (international) | 境外 | openai | `https://api.siliconflow.com/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | siliconflow | [`probed` 探测通过](https://docs.siliconflow.com/en/api-reference/chat-completions/chat-completions) | 对话同通用 OpenAI 兼容路径；重排方言：官方文档 + 模拟上游 |
| `snowflake` | Snowflake Cortex (OpenAI 兼容) | 境外 | openai | 需填写 api_base | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [—（无默认地址）](https://docs.snowflake.com/en/user-guide/snowflake-cortex/open_ai_sdk) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `spark` | 讯飞星火 | 境内 | openai | `https://spark-api-open.xf-yun.com/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://www.xfyun.cn/doc/spark/HTTP调用文档.html) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `stepfun` | 阶跃星辰 | 境内 | openai | `https://api.stepfun.com/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://platform.stepfun.com/docs/api-reference/chat/chat-completion-create) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `streamlake` | StreamLake Vanchin (international) | 境外 | openai | `https://vanchin.streamlake.ai/api/gateway/v1/endpoints` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://www.streamlake.ai/document/DOC/mj9z6fh8lxn87i86jrp) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `streamlake_cn` | 快手 StreamLake 万擎 (国内站) | 境内 | openai | `https://wanqing.streamlakeapi.com/api/gateway/v1/endpoints` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://www.streamlake.com/document/WANQING/me6yi4shauyxx5fhdtv) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `synthetic` | Synthetic | 境外 | openai | `https://api.synthetic.new/openai/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://dev.synthetic.new/docs/api/overview) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `tei` | Hugging Face TEI (text-embeddings-inference) | 私有 | openai | 需填写 api_base | chat completions embeddings generate_content images messages rerank responses speech transcriptions | tei | [—（无默认地址）](https://huggingface.github.io/text-embeddings-inference/openapi.json) | 对话同通用 OpenAI 兼容路径；重排方言：官方文档 + 模拟上游 |
| `tencent_lkeap` | 腾讯云知识引擎原子能力 (OpenAI 兼容) | 境内 | openai | `https://api.lkeap.cloud.tencent.com/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://cloud.tencent.com/document/product/1772/115969) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `tencent_tokenhub` | 腾讯云 TokenHub (广州) | 境内 | openai | `https://tokenhub.tencentmaas.com/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://cloud.tencent.com/document/product/1823/130079) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `tencent_tokenhub_intl` | Tencent Cloud TokenHub (Singapore) | 境外 | openai | `https://tokenhub-intl.tencentcloudmaas.com/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://www.tencentcloud.com/document/product/1300/80632) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `together` | Together AI | 境外 | openai | `https://api.together.ai/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | together | [`probed` 探测通过](https://docs.together.ai/docs/openai-api-compatibility) | 对话同通用 OpenAI 兼容路径；重排方言：官方文档 + 模拟上游 |
| `upstage` | Upstage | 境外 | openai | `https://api.upstage.ai/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://console.upstage.ai/docs/capabilities/chat) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `venice` | Venice AI | 境外 | openai | `https://api.venice.ai/api/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://docs.venice.ai/api-reference/api-spec) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `vercel_ai_gateway` | Vercel AI Gateway | 境外 | openai | `https://ai-gateway.vercel.sh/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://vercel.com/docs/ai-gateway/sdks-and-apis/openai-chat-completions) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `vertex_ai` | Google Vertex AI (Gemini / Claude) | 境外 | gemini | 由区域 / 项目推导 | chat embeddings generate_content messages | — | —（无默认地址） | 模拟上游（未调用真实服务） |
| `vllm` | vLLM | 私有 | openai | 需填写 api_base | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | —（无默认地址） | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `volcengine` | 火山引擎方舟 / 豆包 | 境内 | openai | `https://ark.cn-beijing.volces.com/api/v3` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://docs.volcengine.com/docs/82379/1298459) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `volcengine_anthropic` | 火山引擎方舟 (Anthropic 兼容) | 境内 | anthropic | `https://ark.cn-beijing.volces.com/api/compatible` | chat generate_content messages | — | [`probed` 探测通过](https://ark.volcengine.com/region:cn-beijing/docs/web-search) | 通用 Anthropic 格式代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `voyage` | Voyage AI | 境外 | openai | `https://api.voyageai.com/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | voyage | [`probed` 探测通过](https://docs.voyageai.com/reference/reranker-api) | 对话同通用 OpenAI 兼容路径；重排方言：官方文档 + 模拟上游 |
| `wally` | Wally (RunAnywhere) | 境外 | openai | `https://inference.runanywhere.ai/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://docs.runanywhere.ai/) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `wandb` | W&B Inference (CoreWeave) | 境外 | openai | `https://api.inference.wandb.ai/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://docs.coreweave.com/inference/api-reference) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `watsonx` | IBM watsonx.ai | 境外 | **watsonx**（原生适配） | 需填写 api_base | chat embeddings generate_content messages | — | [—（无默认地址）](https://cloud.ibm.com/apidocs/watsonx-ai) | 官方文档 + 模拟上游（未调用真实服务） |
| `xai` | xAI Grok | 境外 | openai | `https://api.x.ai/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://docs.x.ai/docs/api-reference) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `xfyun_maas` | 讯飞星辰 MaaS | 境内 | openai | `https://maas-api.cn-huabei-1.xf-yun.com/v2` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://www.xfyun.cn/doc/spark/推理服务-http.html) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `xiaomi_mimo` | 小米 MiMo | 境内 | openai | `https://api.xiaomimimo.com/v1` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://mimo.mi.com/docs/zh-CN/quick-start/faq/api-integration) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `xinference` | Xinference | 私有 | openai | 需填写 api_base | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [—（无默认地址）](https://inference.readthedocs.io/en/latest/models/model_abilities/rerank.html) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `zai` | Z.ai (智谱国际) | 境外 | openai | `https://api.z.ai/api/paas/v4` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://docs.z.ai/api-reference/introduction) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `zhipu` | 智谱 GLM | 境内 | openai | `https://open.bigmodel.cn/api/paas/v4` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | zhipu | [`probed` 探测通过](https://docs.bigmodel.cn/cn/guide/develop/http/introduction) | 对话同通用 OpenAI 兼容路径；重排方言：官方文档 + 模拟上游 |
| `zhipu_anthropic` | 智谱 GLM (Anthropic 兼容) | 境内 | anthropic | `https://open.bigmodel.cn/api/anthropic` | chat generate_content messages | — | [`probed` 探测通过](https://docs.bigmodel.cn/cn/guide/develop/claude/introduction) | 通用 Anthropic 格式代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
| `zhipu_coding` | 智谱 GLM Coding Plan | 境内 | openai | `https://open.bigmodel.cn/api/coding/paas/v4` | chat completions embeddings generate_content images messages rerank responses speech transcriptions | generic | [`probed` 探测通过](https://docs.bigmodel.cn/cn/coding-plan/quick-start) | 通用 OpenAI 兼容代码路径（该路径对 TokenJet 真实上游验证过；本厂商未调用） |
<!-- provider-matrix:end -->

### 需要自行填写 api_base 的厂商

下列服务没有预置默认地址。规则是两条都满足才设默认值：**厂商自己的文档页写明了地址**，并且**探测工具在该地址得到了鉴权错误**（见上面的汇总）。2026-12-10 对此前列在这里的服务和 LiteLLM `openai_like` 清单逐个查了官方文档并各探测一次：满足两条的已成为预置（天翼云 `ctyun`、移动云 `cmecloud`、京东云 `jdcloud`、并行 `paratera`、ModelScope `modelscope`、腾讯云 TokenHub `tencent_tokenhub` / `tencent_tokenhub_intl`、快手 StreamLake `streamlake_cn` / `streamlake`、BytePlus `byteplus`、基石智算 `coreshub`、金山云星流 `ksyun`、小米 MiMo `xiaomi_mimo`、SambaNova、Scaleway、DigitalOcean、Helicone、Meta Model API，以及智谱 / 阿里云百炼 / 火山方舟的 Anthropic 兼容端点等，见矩阵）；不满足的留在下表，接入方式是 `custom/<模型>`（或 `custom_anthropic/`）+ `api_base`。表中“探测”指对所列地址发出的那一个无效密钥请求，时间均为 2026-12-10（太平洋时间，UTC 为 12-11），出口在美国。

| 服务 | 情况 |
|---|---|
| 蓝耘 元生代 MaaS | 文档页（JS 渲染）把完整路径 `https://maas-api.lanyun.net/v1/chat/completions` 写在 `base_url` 里，没有请求头说明；官网一篇文章写的是另一个主机 `https://api.lanyun.net/v1`。探测 `https://maas-api.lanyun.net/v1` 返回 401。文档自相矛盾，未设预置 |
| 派欧云 国内站 | `ppinfra.com` / `ppio.cn` 的文档现已重定向到 `ppio.com`（即 `ppio` 预置）；旧地址 `https://api.ppinfra.com/v3/openai` 探测返回 401，但现行文档中找不到它 |
| 昆仑万维 天工、移动云 九天（`jiutian.10086.cn`） | 未找到 / 打不开官方 API 文档（天工能打开的只有旧版 Singularity OpenAPI，带签名、非 OpenAI 兼容） |
| 月之暗面 的 Anthropic 兼容端点 `https://api.moonshot.cn/anthropic` | 文档只写 `Authorization: Bearer`，未提 `x-api-key`（网关的 Anthropic 格式发送后者）：用 `custom_anthropic` + `headers: {Authorization: "Bearer …"}` |
| 华为云 盘古大模型 | 地址按部署分配（`https://{endpoint}/api/v2/chat/completions`，OpenAI 形态） |
| Meta Llama API 旧地址 `https://api.llama.com/compat/v1`、Mistral Codestral 专用端点 `https://codestral.mistral.ai/v1` | 探测均返回 401，但现行官方文档里读不到这两个地址（Meta 现行文档是 `https://api.meta.ai/v1`，即 `meta` 预置；Mistral 只在 2024 年的发布文章里提到主机名） |
| GMI Cloud | 文档写明 `https://api.gmi-serving.com/v1`，但探测（含文档中的模型名）返回 404 “No matching target server” |
| Pinstripes | 文档写明 `https://api.pinstripes.io/v1`，该主机的 TLS 证书已过期，探测未通过 |
| Amazon Nova API、Clarifai、ZeroGPU、Charity Engine、Tensormesh、Vispark、LlamaGate、v0、MariTalk | 官方文档读不到地址、与 LiteLLM 记录的不一致，或主机从本机连不上；各自的情况见 `internal/preset/litellm_providers.json` 的 `reason` |
| 已下线或疑似下线：零一万物（官方公告，2026-09-03 起停止 API；`lingyi` 预置保留名称但不再有默认地址）、Lambda Inference API（论坛公告，2025-09-25）、GitHub Models（官方文档，2026-07-30）、Anyscale Endpoints（主机返回告别页）、Targon（`https://api.targon.com/v1` 返回 410，现行文档无推理 API）、Galadriel / Empower / kluster.ai / Lepton（主机连不上；未读到官方公告，下线与否未证实） | 不设预置 |
| Sber GigaChat | 需要 OAuth 换取 30 分钟有效的访问令牌，静态密钥不可用；未做适配 |
| 地址含账号 / 区域的服务：Cloudflare、Snowflake、Databricks、Azure AI Foundry、watsonx（有预置、无默认地址）；Bedrock 的 OpenAI 兼容端点（`bedrock-mantle.{region}.api.aws`）、Heroku、DataRobot（无预置） | 填写 `api_base` |

LiteLLM 的厂商名即使没有专属预置也能直接写在 `model:` 里：上表中属于 LiteLLM 厂商名的（`meta_llama`、`codestral`、`gmi`、`clarifai` …）会解析为 `custom`，并按 LiteLLM 的习惯去掉前缀后把模型名发给上游，只需补上 `api_base`。

### 不支持的厂商类型

- **Coze（扣子）、Dify**：不是 OpenAI 兼容接口（各自的对话 API：bot / 应用维度、`additional_messages` / `query` + `inputs`），未做适配
- **腾讯混元原生接口（TC3 签名）**、**百度千帆 V1（access_token）**、**Azure AI Foundry `/models` 推理接口**：官方文档分别标注为预下线、已于 2026-08-31 下线、Deprecated；请用各自的 OpenAI 兼容地址（`hunyuan`、`qianfan`、`azure_ai` 预置）。**讯飞星火 WebSocket 旧接口**：HTTP 接口（`spark` 预置）已覆盖，未做
- LiteLLM 厂商名中的非对话类条目——搜索（Tavily、Exa、Serper、SearXNG、Firecrawl …）、向量库（作为厂商名：Milvus、pgvector、S3 Vectors …；Milvus、pgvector、OpenSearch / Elasticsearch 现在可以作为网关托管向量库的后端，见“网关托管向量库”）、智能体平台（LangGraph、A2A、Bedrock AgentCore、Microsoft 365 Copilot …）、订阅 / OAuth 账号类（ChatGPT、GitHub Copilot、Cursor、OpenCode Go）——以及语音 / 图像 / 视频专用的原生接口（Deepgram、ElevenLabs、AssemblyAI 的转写接口、AWS Polly、fal.ai、Stability、Black Forest Labs、RunwayML …）：均未实现。逐个名称及原因见“厂商矩阵”汇总中的“不支持的原因”表（由 `internal/preset/litellm_providers.json` 生成）
- 其他需要专门协议的大模型厂商：OCI Generative AI（OCI 请求签名）、SAP AI Core、Triton、Predibase、Clarifai 的原生接口、NLP Cloud、Petals、Bytez、Cloudflare Workers AI 的原生 run 接口（其 OpenAI 兼容端点可用 `cloudflare` 预置）、Hugging Face 旧版 `api-inference`（现行文档已不再列出）、Vertex AI 上除 Gemini / Claude 之外的合作伙伴模型

## 已知限制

- **数据库验证范围**：存储层测试套件（含从上一版本表结构升级的测试：按上一版本的列清单写入数据后执行迁移）在 SQLite、PostgreSQL 14 与 MySQL 8.4 的真实实例上通过。本版本的表结构变更（版本 6：项目表、密钥与每日汇总的项目列、调用日志的项目 / 会话 / 路由决策列）只做了这一种升级验证，未再用上一版本的二进制建库后由本版本接管。其他版本（如 MySQL 5.7、MariaDB、PostgreSQL 12 及更早）未验证。
- **未对真实厂商 API 做联调**：协议转换、错误分类基于各家公开文档与模拟上游测试；厂商预置的默认地址只做过无效密钥探测（见“厂商矩阵”），没有用真实密钥调用过；零一万物开放平台已停止服务，其预置不再有默认地址。
- **原生云厂商适配（Gemini 原生 / Vertex AI / Bedrock）与厂商直通路由没有任何真实服务的验证证据**：
  - 全部测试都跑在本仓库的模拟上游上（`internal/mockllm`：按官方文档编写、对请求做严格校验的假服务，包括 Vertex 的令牌端点与一个独立于网关签名代码实现的 SigV4 验签器）。SigV4 签名另用 AWS 公布的向量验证（签名文档中的 IAM ListUsers 示例的规范请求 / 待签字符串 / 签名，以及 aws-sig-v4-test-suite 的 7 个用例）。event-stream 解码器、Gemini 与 Bedrock 转换器各做过约 25 秒的模糊测试。
  - 原计划用 TokenJet 聚合服务验证 Gemini 原生协议：其模型列表把 Gemini 模型标为支持 `gemini` 端点类型，但该服务实际不开放原生接口（其文档写明"Gemini 原生协议暂不支持"，试过的 14 个路径均返回 404），因此 Gemini 原生适配同样没有真实服务证据。没有 AWS 与 Google Cloud 凭据，Bedrock 与 Vertex AI 未做任何真实调用。
  - 未能从官方文档核实、按既有认知实现的细节：Gemini 3 对缺失 thought signature 的函数调用返回 400，以及绕过值 `skip_thought_signature_validator`（按 base64 发送，与 LiteLLM 相同）；Gemini 流式响应中函数调用整块到达、最后一块携带完整用量；`functionCall.id` 在 Vertex 上不被接受（网关从不向 Vertex 发送）；`batchEmbedContents` 的请求 / 响应结构（文档现以 `embedContentConfig` 描述 `embedContent`）；Vertex 上 Claude 的 `anthropic-beta` 请求头；Bedrock Converse 的 `inputTokens` 不含缓存 token、`bytes` 字段为 base64、流式增量中 reasoningContent / toolUse 的结构、`amazon-bedrock-invocationMetrics`、`X-Amzn-Bedrock-Input-Token-Count` 响应头、SigV4 服务名 `bedrock`、Nova 的 `reasoningConfig`、Cohere v4 的 `output_dimension`；AWS / Google 各错误的具体文案（分类依据状态码、`error.status` 与 `x-amzn-ErrorType`，文案只用于上下文超长的识别）。
  - 未实现：AWS 的 AssumeRole / Web Identity / 实例与容器角色（IMDS、ECS）/ 共享配置文件凭证（只支持静态密钥、临时密钥三元组、环境变量与 Bedrock API Key；临时凭证不会自动续期）；Google 的 `authorized_user`、`external_account`（工作负载身份联合）凭据与 Vertex express-mode API Key；凭据库（`/credentials`）不能保存 AWS / Vertex 凭据；Gemini Files API 上传、上下文缓存的创建（可经直通路由调用）；Bedrock 上非 Claude 模型的 InvokeModel 对话（请用 Converse）、Bedrock 的 http(s) 图片地址（需内联）、`response_format: json_object`；Gemini / Bedrock 的图片生成、语音、重排接口；Vertex 上除 Gemini 与 Claude 之外的合作伙伴模型。
  - 行为上的取舍：Gemini 工具调用 id 内嵌 thought signature，可能长达数百字节以上，同一会话之后若回退到对工具调用 id 有长度限制的厂商（如 OpenAI 限 40 字符）会被拒绝；Anthropic 客户端经 OpenAI 中间格式到达 Bedrock Converse 时，带签名的 thinking 块不会回传（需要完整保真时请用 `bedrock/invoke/`，它不经过转换）；Gemini 提示词被安全策略拦截时返回 200 且 `finish_reason: content_filter`，不触发内容策略回退；Titan 向量每条输入一次调用（并发 8，单次请求最多 256 条）。
- **厂商直通路由**：不走响应缓存、不做跨模型回退；输出护栏只能拦截不能脱敏（非流式整体拦截，流式在违规片段写出前中断连接，客户端看到的是被截断的流）；请求体不是 JSON 对象时（如文件上传）不经过输入护栏；使用 AWS SDK 时网关只取签名中的 Access Key Id 作为网关密钥，不校验客户端签名；Gemini 不带 `alt=sse` 的流式（JSON 数组）会原样流式回传，但用量在结束后才解析且超过 16 MiB 时改为估算；通过名称匹配厂商模型 id 时不支持通配部署；直通路由下 Vertex 访问令牌被提前吊销不会自动重试；只支持 GET / POST / DELETE；`/gemini/...` 直通路由只能到达 Gemini 格式的部署（要让 Gemini 客户端使用其他厂商的模型，请用根路径上的 Google 原生接口）；不带模型名的账号级请求默认仅限管理员（LiteLLM 对任意密钥开放；可用 `general.passthrough_account_resources` 放宽）。
- **Google 原生客户端接口**：转换方向（Gemini 请求 → 其他厂商）对真实上游验证过（见上表），Gemini 上游的原样转发方向只在模拟上游上验证。思考内容只有上游以 `reasoning_content` 返回时才有 `thought` part（对 TokenJet 的 Claude 与 Gemini OpenAI 兼容端点，请求了 `includeThoughts` 但没有返回思考文本；后者返回了 `thoughtsTokenCount`）。`thinkingBudget: 0` / `-1` 对非 Gemini 上游不产生任何参数（使用上游默认）。多候选（`candidateCount > 1`）映射为 `n`，未对真实上游验证。模型历史中由模型生成的媒体 part 不会转给非 Gemini 上游。不支持 `:generateAnswer`、`:predict`、Files / 缓存 / 批处理等资源接口（请用 `/gemini/...` 直通）、`v1alpha` 路径与 Live API。
- **Realtime API 没有真实 OpenAI / Azure 服务的验证证据**（无账号）：全部验证针对本仓库的模拟上游（`internal/mockllm/realtime.go`，一个真实的 RFC 6455 服务端）进行，另用独立实现的客户端（Python `websockets` 17.4）驱动网关验证了互操作。按文档实现、未能实测的细节：上游临时密钥（`ek_…`）可用于 `Authorization: Bearer` 方式的 WebSocket 连接；`response.done` 的 `usage.input_tokens` 包含缓存 token、`input_token_details.audio_tokens` 包含缓存音频 token；`?call_id=` 事件通道对部署密钥开放且通话结束时由上游关闭；`/v1/realtime/calls` 的 `Location` 头格式；Azure 的 `/openai/v1/realtime?model=<部署名>` 路径与 `api-key` 头。其他限制：未实现 GPT-Live（`/v1/live/*`）、Vertex AI Live、SIP 通话的 accept / refer / reject；转录用量仅 token 型计费，按时长（`seconds`）返回的转录用量不计费（`model_info` 没有按秒单价）；转录事件的 token 按会话所用部署的单价计，而非转录模型自己的单价；配置了出站代理（`proxy`）的部署不能用于 Realtime（WebSocket 不会绕过代理直连，直接拒绝）；经 JWT / SSO 身份建立的会话只定期复查预算，不能复查身份本身，且这类身份不能签发会话令牌；输出护栏不适用；WebRTC 通话不经过输入护栏；多副本时会话与通话观察者都在处理该请求的副本上，`/calls/{id}/hangup` 必须打到同一副本；每个会话在网关上占用 3 个 goroutine（两个方向的转发与一个监督）。
- **Realtime 翻译会话**：只在模拟上游上验证。事件名、请求 / 响应结构取自 OpenAI 的 API 参考（2026-12-10）；**计费口径是网关自己的测量**——参考文档没有任何用量事件，也没有说明计费的是输入音频、输出音频还是会话时长，网关按输入音频时长（可另配输出单价）计，可能与厂商账单不一致；WebSocket 会话只认 24 kHz PCM16 单声道（文档中唯一的输入格式）来换算时长；客户端不发音频的时间不计费；`session.closed` 若带 `usage.input_seconds` / `output_seconds`（文档没有，LiteLLM 会读取）则以它为准。WebRTC 翻译通话：`/v1/realtime/translations/calls` 的 `Location` 头、观察者通道 `?call_id=` 在翻译路径上是否可用、挂断接口是否适用，文档均未说明，按与普通通话相同的方式实现（与 LiteLLM 相同）；只接受会话令牌（不接受直接用网关密钥建通话）；按通话时长计费。Azure 的翻译路径（`/openai/v1/realtime/translations`）由 SDK 源码推断，微软文档未给出字面地址。未声明每秒单价的部署上的翻译会话以零费用记录（启动日志无提示，首次计费时记一条 WARN）。输入护栏对翻译会话没有可检查的内容（只有音频）
- **接口能力门禁**：按 `mode` 推导的默认限制是本版本新增的行为——此前把 `mode: embedding` / `image` / `rerank` / `audio` 的模型用于对话接口的请求会被转发到上游，现在由网关以 400 拒绝；需要旧行为时给该部署设 `model_info.enforce_supported_endpoints: false`。
- **告警与回调未对真实服务验证**：飞书、钉钉、企业微信按官方文档实现并用本地 mock 校验签名；`langfuse` 回调使用其旧版 ingestion 接口，新版可能已停用，新部署请用 `langfuse_otel`。各回调、OpenTelemetry、密钥管理器、第三方护栏分别对什么做过验证，见下文“对真实服务的验证情况”。
- **Token 估算**：上游不返回用量时按字符估算（非分词器），`/v1/messages/count_tokens` 同为估算值。
- **流式输出护栏只能拦截不能脱敏**；流式中超过约 4 KiB 的敏感片段可能漏检。带 `decode` 的输出护栏在流式响应中每累计约 2 KiB 及结束时检查一次，命中时编码片段本身已经发出，只能截断其后的内容。
- **提示词注入检测是规则匹配，不是分类器**：只识别已知说法（中英文），换一种表述或用其他语言即可绕过，讨论提示词注入的正常文本也可能被判为命中；没有用标注语料测过检出率与误报率。建议先以 `action: log` 上线观察，再决定是否改为 block。不检查 PDF、Office 文档、图片中的文字，也不检查直接交给多模态模型的音频（只检查转写接口返回的文本）；厂商直通路由不区分文本来源，一律按用户输入处理；经文件接口上传后按 `file_id` 引用的文件不检查。
- **熔断状态、管理面登录节流为各副本独立**；限流在 Redis 故障时默认退化为各副本本地限流。
- **钉钉 / 飞书 / 企业微信登录未对真实服务验证**：三种控制台登录依据各厂商官方文档实现，目前只在本地模拟服务（fake server）上通过测试，尚未在真实的钉钉 / 飞书 / 企业微信环境中验证，上线前请在测试企业中完整走通登录、权限白名单和部门映射。已知限制：飞书使用文档标注为"历史版本"的 `authen/v2/oauth/token` 与 `tenant_access_token/internal` 接口（新版 v3 接口未实现）；钉钉通讯录查询使用旧版 `oapi.dingtalk.com`（`gettoken`、`topapi`）接口；企业微信不获取手机号 / 邮箱等敏感信息（需成员 OAuth2 手动授权，未实现）；部门白名单与团队映射只匹配成员的直属部门，不展开上级部门；登录 state 的"一次性"在单个网关进程内保证，多副本部署时依赖厂商授权码的一次性。
- **MCP 网关的范围**：代理 tools / prompts / resources，不代理 sampling / elicitation / tasks / `resources/subscribe` / `completion/complete` / logging，也不代理 2026-07-28 的 `input_required` 结果；工具结果里的资源链接 URI 不改写（提示词与资源读取结果中的会改写）；资源 URI 的 `mcpgw://<别名>/` 前缀会让依赖原始 scheme 的客户端行为（如按 `ui://` 识别）失效；上游 OAuth 仅实现客户端凭证授权并需显式配置 `token_url`（**未实现**：按用户的授权码 + PKCE 交互式授权、动态客户端注册 / CIMD、RFC 9728 / RFC 8414 端点发现、`private_key_jwt`），令牌缓存为各副本独立；OAuth 只在本地模拟的令牌端点上测试过，未对真实授权服务器验证；不支持 stdio 上游；`/mcp` 的响应始终是单个 JSON（不开服务端推送流，`GET` 返回 405，不转发进度通知）；不支持 JSON-RPC 批量请求；对 2026-07-28 上游不订阅 `subscriptions/listen`（工具列表靠 TTL 刷新）；网关签发的会话 ID 是自包含的签名令牌，任一副本可校验，但 `DELETE` 只在处理它的副本上吊销；工具描述原样转发（仅限长，可用 `tool_name_to_description` 覆盖）；通过接口添加的上游不走环境变量中的出站代理；对话中的工具循环在 `stream: true` 时先完成循环再把最终结果以流的形式一次性送出；Anthropic 格式的 `/v1/messages` 不支持挂接网关 MCP 工具；控制台“接入示例”中的 Claude Code / Cursor 配置依据其公开文档编写，未用这两个客户端实测。已用官方 Python SDK（2.3.0，客户端与服务端；legacy / auto / 2026-07-28 三种模式，Streamable HTTP 与 SSE 两种上游）与 MCP Inspector CLI 联调，覆盖 tools、prompts、resources 与资源模板；未对其他厂商的远程 MCP 服务验证。
- **标签预算不是访问控制**：标签由调用方自行填写，不带标签即可绕开该标签的预算；要限制某个调用方请使用密钥 / 团队 / 组织预算。
- **预算窗口边界**：窗口重置时刻之前已发出、之后才落库的请求费用会计入新窗口（落库延迟通常为数百毫秒）；多副本下各副本的窗口计数经数据库同步，延迟与其他预算相同。
- **与 LiteLLM 的有意差异**：上游不可达时默认返回 502（LiteLLM 为 500；502 更准确，OpenAI / Anthropic SDK 对两者同样重试；需要与 LiteLLM 一致时设 `router.connect_error_status: 500`，只影响“未收到任何 HTTP 响应”的传输层失败，上游自己返回的 5xx 不改写）；权重为 0 的部署在**所有**路由策略下都只作备份（LiteLLM 仅在 simple-shuffle 下如此）；部署级 TPM / RPM 上限在所有路由策略下都强制执行；删除用户会同时删除其名下密钥（保留墓碑记录），仍有团队的组织不能删除。
- **网关托管向量库与 RAG 的限制**：
  - 后端只在本机临时容器上验证（见“对真实服务的验证情况”）；未对托管云服务（阿里云 / AWS OpenSearch Service、Elastic Cloud、Zilliz Cloud、云上 PostgreSQL）验证；未实现 AWS OpenSearch Service 的 SigV4 认证与客户端证书；HTTPS 后端使用系统根证书，不能配置私有 CA
  - 只支持余弦相似度；向量维度与索引在后端创建后固定（已有库的后端不能改 type / index / dimensions）；同一后端上的所有库共享一个索引，靠 scope / store_id 过滤隔离（OpenSearch / ES 的属性字段数上限设为 5000，属性键多的租户会共同消耗这个上限；单个文件属性至多 16 个键）
  - 只能导入 UTF-8 文本（txt / md / csv / json / html 等），PDF、Office 文档需先转为文本；单文件默认上限 20 MB、4000 块；导入在请求内同步完成，大文件会让请求耗时较长，客户端断开会让该文件标记为失败
  - 不支持修改已导入文件的 `attributes`、读取文件的切块内容（`files/{id}/content`）；文件批次是同步完成的，`cancel` 不起作用
  - 检索查询取最后一条用户消息（不像 LiteLLM 的 Responses 模拟那样让模型生成查询）；流式 `/v1/responses` 会注入检索内容，但不返回 `file_search_call` 项与引用注释；流式 Chat Completions 的检索结果在 `[DONE]` 之前单独一个分块返回；带检索的请求不使用响应缓存
  - 后端或向量模型故障时请求照常进行（不注入上下文），失败原因写在 `provider_specific_fields.vector_store_search_failures` 与 `route_info` 的 `failed=` 中
  - pgvector 依赖扩展的 `hnsw.iterative_scan`（0.8 起）保证过滤后仍能取满 k 条；更早的版本在租户数据很少时可能返回少于 k 条。`CREATE EXTENSION vector` 需要数据库权限，没有权限时请由 DBA 预先创建；pgvector 连接会读取网关进程环境中的 `PGSSLCERT` 等 TLS 相关变量
  - Milvus 检索使用 Strong 一致性（导入后立即可查，代价是延迟较高）；`ne` / `nin` 过滤对没有该属性的块的处理与内存实现不同（Milvus、OpenSearch 中缺少该属性的块不一定被视为“不等于”）
  - 对话中的检索要求调用方对库的向量模型有权限；只在 `/v1/chat/completions` 与 `/v1/responses` 生效，`/v1/messages`（Anthropic 格式）不支持；`/v1/rag/query` 只能检索网关托管的库
- **评测与技能的限制**：
  - **都只对模拟服务验证**，未对真实 OpenAI / Anthropic 账号验证
  - 评测的费用依赖上游在 run 结束时返回的 `per_model_usage`；按模型名找价目（同一账号上 `upstream_model` 相同，或为其带日期的快照名），找不到时按评测所在部署的价格计；run 7 天未结束则不再轮询；读取账号中存储数据的数据源仅主密钥可用
  - 评测只支持 OpenAI 格式（含 Azure 资源级 v1 路径，未验证）的部署；技能只支持 Anthropic 官方 API 格式的部署（不支持 Vertex AI / Bedrock 上的 Claude）
  - 技能上传在网关内存中重组（单次上限 32 MB）；技能文件内容不经过护栏；`/v1/skills` 的默认列表只返回调用方自己的技能（Anthropic 的技能用 `?source=anthropic` 查看）
  - `container` 字段中的容器 ID（复用代码执行容器）不做归属校验，与此前行为一致；`/v1/chat/completions` 转到 Anthropic 部署时 `container` 字段不会被转发
- **对象类接口（视频、向量库、微调、Assistants、容器）的限制**：
  - 除一个 TokenJet 视频任务外，**全部只在模拟上游上验证过**，没有对真实的 OpenAI / Azure 账号验证
  - 归属索引只认识通过网关创建的对象：在厂商控制台或绕过网关创建的向量库、助手、文件等，普通密钥无法引用（主密钥可以引用索引中没有的 ID，但没有“认领”接口把它们分配给某个租户）
  - “同一厂商账号”按厂商、`api_base`、凭据、`api_version` 全部相同来判断；同一账号下用两把不同密钥配置的部署会被当作两个账号，对象不能互相引用
  - 视频的单价需要自己配置（`video_cost_per_second` 等），网关不带价目表；未配置单价的部署，任务完成后记一条费用为 0 的记录并打印告警。LiteLLM 的 `output_cost_per_second_<分辨率>`、`output_cost_per_video_clip`、按输入图片计费未实现（用 `video_cost_per_second_by_size` 代替前者）
  - 异步计费依赖网关查询到任务的终态：创建后 7 天仍未结束的对象不再轮询；对象被上游删除（404）即视为结束、不计费；每个副本都会轮询未结束的对象（计费只发生一次，上游查询次数随副本数增加）；批任务（`/v1/batches`）不在自动轮询范围内，仍只在调用方查询时计费
  - 无模型接口（向量库、线程、容器）创建时固定取模型组中第一个可用部署，不做负载均衡与重试；视频创建走路由器
  - Assistants：助手生成的回复由上游在请求返回之后产生，经 `GET .../messages` 取回时**不经过输出护栏**；`submit_tool_outputs` 提交的工具结果不经过护栏；流式 run 的事件原样转发；run 的费用单独记为 `run-<id>` 一行，发起 run 的那次请求本身费用为 0
  - 向量库的 `files/{file_id}/content` 返回调用方自己上传的文件内容，不经过输出护栏（只有 `/search` 的结果经过）；文件内容本身在上传时不做护栏检查
  - `/v1/moderations` 的输入同样经过输入护栏：配置了拦截类护栏的密钥无法把违规文本送去审核（按需为该密钥豁免护栏）
  - `/v1/responses` 现在会校验请求引用的向量库 / 文件 / 容器归属：此前可以引用任意 ID 的调用（例如引用绕过网关上传的文件）会得到 400
  - 对话接口（`/v1/chat/completions`、`/v1/messages`）内容里的 `file_id` 不做归属校验（与此前行为一致）
  - 容器按时长计费、`/v1/search` 以外的联网搜索计费、微调中 OpenAI 按 epoch 的训练价均未建模
  - 归属索引保存每个对象最近一次的上游表示（供列表与控制台使用）：其中可能含提示词、以及部分厂商返回的带签名下载地址（TokenJet 的 `source_video_url`），具有只读管理角色的密钥可以在“任务与对象”页看到
- **与 LiteLLM 相比未实现**：LiteLLM 控制台的用户名密码登录与其会话令牌（`/v2/login`、`litellm_login_` 令牌）、JWT 到密钥的映射表（`/jwt/key/mapping`）、工具 / 工作流清单（`/v1/tool/list`、`/v1/workflows`）、GDPR 合规检查接口（`/compliance/gdpr`）、回调日志回放（`/v1/rust_control_plane/logs`）、`/spend/capture_rate` 对 Bedrock / Azure / Vertex 账单接口的读取（仅 OpenAI，其余厂商手工填入账单金额）、团队级的 `router_settings`（密钥级仅标签路由开关生效）、自动路由中的 adaptive / quality / switchyard 路由与 `/auto_router/*` 管理接口、项目级 `budget_id` / `model_max_budget` / `object_permission` / `guardrails`、凭据库中 api_key / api_base / api_version 之外的字段（AWS、Vertex 等凭据）、经 Redis 跨副本共享的熔断状态、Redis 中的消费计数器、LiteLLM 护栏注册表中的团队提交 / 审核流程（`/guardrails/register`、`/guardrails/submissions`）、护栏策略的管道 / 模板 / AI 建议 / 影响评估（`pipeline`、`/policies/test-pipeline`、`/policy/templates*`、`/policies/attachments/estimate-impact`；策略、版本、附件与解析已实现，见上）、`custom_code` 护栏的网络原语与完整 Python（已实现受限子集，见上）。OpenAI 兼容接口中（按 LiteLLM commit `7c04b09b` 的路由表逐项对照）：`/v1/videos/characters` 与 `/v1/videos/characters/{id}`（角色上传，未实现）、LiteLLM `/v1/evals` 的 `/v1/evals/{id}/cancel`（OpenAI 没有这个路由）、`/v1/skills` 的 `query` / `top_k` 语义检索（LiteLLM 仅对其自有 `litellm_proxy` 技能提供）与 LiteLLM 自有技能（`litellm_skill_` 前缀，网关把 SKILL.md 注入系统提示词的那一套）、`/v1/indexes`（它只是给 `/milvus/*`、`/azure_ai/indexes/*` 原生直通路由起别名；这两条直通路由面对的是所有租户共用的向量库，无法做租户隔离，故不提供）、配置文件的 `vector_store_registry` 段（用 `vector_stores.backends` 声明后端，库由调用方或 `/vector_store/new` 创建）、`/vector_store/new` 登记已有的厂商托管向量库 ID（厂商托管的库通过 `/v1/vector_stores` 创建并经归属索引隔离）、Bedrock Knowledge Bases / S3 Vectors / Azure AI Search / Vertex AI RAG / Gemini / OpenAI 作为 `/v1/rag/ingest` 的目标（只支持网关托管库的四种后端）、`file_url` 导入（网关不代为下载任意地址）、`/v1/rag/query` 的 `rerank`、向量库与 RAG 请求的 `vector_store_search_failure_mode: error`（检索失败总是按 LiteLLM 默认的 annotate 处理）、`/v1/search` 的各厂商原生适配（Tavily、Exa、Serper、SearXNG 等，仅支持 Perplexity Search 格式的上游）与 `search_tools` 配置段 / `/search_tools` 管理接口（搜索工具用 `mode: search` 的模型表示）、`/v1/ocr` 的文件上传形式与 Mistral 以外的 OCR 厂商格式、`/utils/token_counter?call_endpoint=true` 与 `/v1/responses/input_tokens` 的厂商侧计数（只返回网关估算值）、`/v1/memory`、`/v1/agents`、`/a2a`、`/v1beta/interactions`、`/v1/live/sessions`、`/v1/realtime/transcription_sessions`、`/v1/extraction`、`/v1/decisions`、`/v1/systemone`、Assistants 的 `assistant_settings` 配置段（目标按模型与归属索引决定）、微调的 `finetune_settings` 配置段与 Vertex AI 微调。提示词管理中：配置文件定义的提示词（`prompt_type: config`）、厂商专用的提示词集成（Langfuse、Humanloop、Arize Phoenix、Bitbucket、GitLab、LangSmith、Braintrust、Opik、自定义 Python 类；创建时按名称拒绝）、用 PATCH 原地改写某个版本的模板（stllm 的版本不可变，PATCH 只改 `prompt_info`）。LiteLLM 厂商枚举中未覆盖的条目（搜索 / 向量库 / 智能体 / 订阅账号类条目、语音与图像专用的原生接口、OCI / SAP / Triton 等需专门协议的厂商、Coze / Dify；见“厂商矩阵”一节末尾）、原生适配上的流式透传（Replicate SSE、SageMaker 响应流）、Kafka 的幂等 / 事务生产者。逐项对照见 [`conformance/README.md`](conformance/README.md)。
- **限流窗口**：默认采用滑动窗口计数（上一分钟按比例折算），窗口边界处无法突发到限额的 2 倍；对极小的限额（如 RPM 1），被拒绝后最长约 120 秒才恢复。如需与 LiteLLM 一致的“自首次请求起 60 秒”语义，可设置 `rate_limit.algorithm: fixed`：每个限流对象（密钥 / 团队 / 项目 / 组织 / 全局）各自的窗口从其首个放行请求开始、持续 60 秒，RPM 与 TPM 共用该窗口，`Retry-After` 为窗口剩余时间；代价是跨窗口边界时短时间内最多可放行 2 倍限额。该配置修改后需重启，多副本必须保持一致（两种算法在 Redis 中使用不同的键，不互通）。固定窗口的 Redis 脚本只在单实例 Redis 上测试过，未在 Cluster / Sentinel 上验证。
- **自动路由**：未实现 LiteLLM 的 adaptive / quality / switchyard 路由，以及复杂度路由的 heuristic_v2、capability、heuristic_first、hybrid 分类方式、会话粘滞、上下文压缩、按缓存成本路由、按档位覆盖请求参数（这些配置项处于开启状态时注册会被拒绝，不会被静默忽略）；复杂度路由的默认关键词表为 stllm 自有（含中文词汇），与 LiteLLM 的默认表不同，可通过配置替换；语义路由取每条路由中最相近的一条示例语句的余弦相似度与阈值比较，与 LiteLLM 所用的 semantic_router 库的聚合方式可能不同；自动路由不能嵌套；配置文件中的自动路由只能以配置文件中的模型为目标；模型访问组不包含自动路由模型，需在密钥 / 团队的 models 中直接列出其名称；语义路由的向量缓存为各副本独立；路由器自身的示例语句向量与分类调用记为无密钥的日志行（别名 `auto-router`）；使用语义或 LLM 分类时，调用方的输入护栏会对提问多执行一次；`X-Stllm-Auto-Router-Reason` 响应头会向调用方透露命中的规则名。LLM 分类与语义路由只在模拟上游上验证过，未对真实模型验证。
- **标签路由**：标签由调用方填写，不是访问控制手段；未实现 LiteLLM 的 `!标签` / `&标签` / `tag_regex` / `allow_fail_open`。
- **项目**：项目下仍有密钥时不可删除或迁移团队；密钥不可直接更换项目（先传 `project_id: null` 解除）；删除团队会连同其项目与密钥一并删除；指向不存在项目、或与项目不同团队的密钥在鉴权时一律拒绝。团队管理员管理本团队项目无需额外开关（LiteLLM 需在 `team_admin_editable_team_fields` 中授予 `projects`，且删除仅限全局管理员）。项目预算不超过团队预算的校验只在写入项目时进行，之后调低团队预算不会回头校验；`/project/update` 的记录、预算窗口与预算池分步写入（与组织相同），中途失败会留下部分更新；项目限流未在 Redis 后端上做端到端测试；JWT / SSO 身份不归属项目。
- **请求队列**：队列在每个副本的内存中，不跨副本、不落盘，进程退出时排队中的请求与处理中的请求一样丢失；优先级由调用方自行填写，网关不限制谁可以使用高优先级；只为“模型组没有容量”排队，调用方自身的密钥 / 团队限流仍然立即返回 429。
- **运行时路由设置**：同一参数被两个副本同时修改时后写入者生效（回退规则以“整类规则”为单位保存）；`timeout`、`model_aliases` 等其余路由参数只能在配置文件中修改。
- **凭据库**：只支持 api_key、api_base、api_version 三个字段；凭据的 api_base 与模型的 api_base 适用同一 SSRF 策略。
- **消费捕获率**：读取 OpenAI Costs API 的部分只在本地模拟服务上测试过，未对真实 OpenAI 账单接口验证；网关按 `server.timezone` 的自然日汇总，OpenAI 按 UTC 日出账，跨日对比请以整段时间为准。
- **会话视图**：会话 ID 由调用方提供、未经验证，只用于归集展示，不能作为访问控制或计费依据。
- **上游超时默认返回 504**（LiteLLM 为 408），可用 `router.timeout_status: 408` 切换。
- **厂商预置与原生适配**：默认地址的证据最多到“官方文档上印着这个地址，且该地址以鉴权错误拒绝了一个无效密钥”（`probed`，探测自美国出口，一次性快照），不代表账号、模型或境内网络下的可用性；`deepseek`、`minimax`、`sensenova` 三个既有预置的默认地址本版本按文档改动过（见“更多厂商”），`cohere` / `cohere_compat`（探测被 403 网页拦截）与 `nvidia_nim`（文档示例模型已下线，探测得到 410）的地址只有文档为证。五个原生适配**全部没有真实服务证据**，已知的文档空白（均已在代码注释中标出）：DashScope 原生接口中 assistant 工具调用与工具结果消息的请求侧写法、流中途错误事件的形状；Cohere 流在 `message-end` 之后是否还有 `[DONE]`；watsonx 流的结束标记与用量所在事件、IAM 令牌请求的表单编码示例；Replicate 的 `metrics.input_token_count` / `output_token_count`（不在其文档的 schema 中，存在时采用，否则用量为估算）；SageMaker 的 SigV4 服务名 `sagemaker`（AWS SDK 的取值，API 参考页未写明）。功能上的取舍：Cohere 不能强制调用某个指定工具（`tool_choice` 指定函数时按 `REQUIRED` 处理）、不支持 `n > 1` 与音频输入；Replicate 与 SageMaker（`tgi` 载荷）把对话压成一段提示词，不支持工具调用与多模态，二者的流式都是完成后一次性回放（未使用 Replicate 的 SSE 流与 SageMaker 的 `InvokeEndpointWithResponseStream`）；Replicate 的一次调用（创建 + 轮询）受部署 `timeout` 约束，未设置时可一直轮询到客户端断开；SageMaker 只支持静态 / 临时密钥与（配置文件部署的）`AWS_*` 环境变量，不支持 Bedrock 式的 API Key；watsonx 的令牌缓存为各副本独立，IAM 地址只能由网关进程的环境变量 `STLLM_WATSONX_IAM_URL` 覆盖；DashScope 原生向量只返回稠密向量（`output_type: sparse` 会报错）。原生适配的部署不能用于 Realtime、文件 / 批处理与 Responses 原生透传
- **重排**：各方言只转发该厂商文档列出的字段，其余请求字段被丢弃（`generic` 方言原样转发）；对象形式的文档被压成一段文本后发送（Together 原生的对象文档 / `rank_fields` 语义不保留）；`return_documents` 返回的是请求里的原文，而不是厂商可能截断 / 切块后的文本；Cohere 的 `relevant_spans` 透传，其他厂商的附加字段（Jina 的 `embedding` 等）不返回；按检索次数计价且厂商未报告次数时的“每 100 篇文档 1 次”是按 Cohere 定价说明做的近似，不考虑长文档被切块；没有 Azure / Bedrock / Vertex 上的重排
- **OpenTelemetry**：GenAI 语义约定目前处于 Development 状态（属性名取自 2026-12-10 的 `open-telemetry/semantic-conventions-genai` 文档），后续可能变更。只支持 OTLP/HTTP + protobuf（不支持 gRPC 与 OTLP/JSON）。span 由调用日志行在后台生成：流式请求的上游尝试 span 只覆盖到上游返回响应头为止（之后的流式输出由根 span 覆盖）；流式输出护栏、自动路由的辅助调用、对话内 MCP 工具循环没有单独的子 span（MCP 工具调用是各自独立的 trace，不挂在对话的 trace 下）；不导出 `gen_ai.response.finish_reasons`；`/v1/responses`、`/v1/embeddings` 等接口有根 span 与上游尝试 span，但没有护栏 / 缓存子 span；根 span 的 `gen_ai.request.model` 是实际提供服务的模型组（发生回退时与请求的模型不同，原模型见 `stllm.fallback_from`）；`gen_ai.provider.name` 仅对 azure / bedrock / vertex 映射为约定中的标准值，其余为 stllm 的厂商预置名。从磁盘缓冲回放的调用记录（数据库写入跟不上时）不带子 span 与调用方的 trace 上下文，以请求 ID 派生的 trace id 导出为单个 span。指标的 token 计数不区分模态（`gen_ai.token.modality=unknown`）。采样决定在请求开始时做出，发往上游的 `traceparent` 采样标志以它为准——因失败而被补导出的 trace，上游看到的标志仍是“未采样”。每个请求最多 64 个子 span；队列满时丢弃最新的 span（只在停机日志中汇总，暂无 Prometheus 指标）。配置修改需重启。已对真实的 OpenTelemetry Collector 与 Jaeger 验证（见下表），未对任何商业 APM / 云厂商的 OTLP 入口验证。
- **Langfuse（OTLP）回调未对真实 Langfuse 验证**：依据 Langfuse 文档实现（入口路径、`x-langfuse-ingestion-version: 4`、`langfuse.*` 属性映射），只在本地 OTLP 接收器上测试；自建 Langfuse v3 需要 ClickHouse、PostgreSQL、Redis、对象存储等六个容器，本次因测试机 Docker 磁盘空间不足未启动。认证方式：配置了 `public_key` 时用 HTTP Basic（public_key:secret_key），否则用文档当前示例的 `Authorization: Bearer <secret_key>` + `langfuse-project-id`；两种方式在真实服务上是否都被接受未验证。该回调忽略采样比例，导出每一个请求。
- **语义缓存**：只用于 `/v1/chat/completions` 与 `/v1/messages`；相似度只比较最后一条用户消息，多轮对话只有在此前的全部轮次完全相同的情况下才可能命中；相似度由向量模型决定，阈值过低会把“相似但答案不同”的提问当作命中（默认 0.95，请按所用向量模型调校）；每次查找最多比较同一分区内最新的 `max_scan` 条（默认 1000），更早的条目不参与；索引只保存“向量 → 精确缓存键”，回答本身在精确缓存里，回答过期或被淘汰后对应的索引条目视为未命中；开启输出护栏时回答不进缓存，因此也不会有语义命中；向量调用走路由器的部署级限流，但不计入调用方自己的 RPM；相似度没有独立的日志列，记录在 `route_info` 中。Redis 后端把向量存为 Redis 列表、由网关逐条比较（每次查找传输该分区全部向量，最多 `max_scan` × 维度 × 4 字节），**没有使用** Redis 的向量检索命令（RediSearch `FT.SEARCH` / Redis 8 向量集合只做探测并写入启动日志）；内存后端的索引为各副本独立。只在模拟向量模型（词袋哈希）上验证，未对真实向量模型验证命中质量。
- **日志回调的投递语义**：回调是"尽力而为"的旁路，不是计费依据（计费以数据库为准）。回调队列满、目的端长时间不可用或进程被强杀时记录会丢失（计入 `sink_dropped` / `sink_errors` 指标与日志）；S3 回调未上传的数据只在内存中，进程异常退出即丢失，正常停机时最多等待约 20 秒做最后一次上传。Elasticsearch / S3 之外的回调重试可能产生重复记录（可按 `request_id` 去重）。
- **S3 回调**：对象键按**对象开始写入时的 UTC 小时**分区，而不是每条日志自身的时间；不做启动时的桶存在性检查（桶不存在时表现为运行期上传失败日志）；不使用分片上传（单对象大小由 `max_size_mb` 控制）；阿里云 OSS、腾讯云 COS、AWS S3 未用真实账号验证（它们与 MinIO 使用相同的 SigV4 PutObject，OSS / COS 需虚拟主机风格，网关按域名后缀自动选择）。
- **阿里云 SLS 回调**：按官方文档（请求签名、公共请求头、PutLogs）与官方 Go SDK 的 `log.proto` 字段号实现，**仅在本地模拟服务上验证**（模拟服务独立复算签名并解码 protobuf），未对真实 SLS 账号验证；只实现 V1 签名（hmac-sha1）与 deflate 压缩（lz4 / zstd 不在标准库内）；写入方式固定为负载均衡写入（`/shards/lb`）。
- **Datadog 回调**：按官方 API 文档实现，**仅在本地模拟服务上验证**，未对真实 Datadog 账号验证；`timestamp` / `status` 作为普通属性发送，是否被识别为日志时间与级别取决于 Datadog 侧的管道配置（未验证）；未实现 LLM Observability。
- **Elasticsearch / OpenSearch 回调**：已在真实 OpenSearch 2.19.1 上验证；**未在真实 Elasticsearch 上验证**（`_bulk` 协议相同）；不创建索引模板 / ILM 策略（字段映射由服务端动态推断，建议自行配置模板）；未实现 AWS OpenSearch Service 的 SigV4 认证。
- **Kafka 回调**：至少一次投递，**没有幂等生产者与事务**——确认丢失后的重发会产生重复记录（按 key / `request_id` 去重）；缓冲只在内存中，进程被强杀或集群不可达超过停机冲刷上限（20 秒）时未送达的记录丢失；压缩只有 gzip（标准库没有 snappy / lz4 / zstd）；不支持 SASL OAUTHBEARER / GSSAPI，SCRAM 口令不做 SASLprep 归一化（含特殊 Unicode 字符的口令可能无法认证），不支持连接重认证（KIP-368：会话到期后 broker 断开，生产者重连）；只使用非 flexible 的协议版本（ApiVersions v0、Metadata v1–v8、Produce v3–v8，Kafka 0.11 起可用，已在 4.3.1 上验证；未来移除这些版本的 broker 将无法使用）；每轮向各 leader 并行发送并等待全部返回，一个连接超时的 broker 会让其他分区的下一批最多推迟一个请求超时；主题需已存在或由 broker 自动创建（元数据请求带 `allow_auto_topic_creation`）；回调没有独立的 Prometheus 指标（送达 / 重发 / 丢弃数在停机日志与回调错误计数中）。真实 broker 上验证过的范围见“对真实服务的验证情况”
- **阿里云、腾讯云内容安全未对真实账号验证**：按官方文档实现，签名算法分别复现了官方文档中的示例值（阿里云 V3 签名示例、腾讯云签名方法 v3 示例），接口调用只在本地模拟服务上测试（模拟服务用独立代码重新计算并校验签名）。阿里云默认使用的 V1 签名（HMAC-SHA1）文档没有给出可复现的示例值，只由模拟服务校验；业务参数放在 POST 表单体中发送（产品文档示例放在查询串中），真实服务是否接受未确认。上线前请用真实账号走通一次
- 阿里云 / 腾讯云 / OpenAI Moderations 不返回脱敏文本，`action` 只能是 block 或 log（配置 mask 会在加载时报错）
- 单次调用的长度上限靠拆分处理：阿里云按 2000（输入）/ 5000（输出）字符、腾讯云按 10000 字符拆分并发调用，每段文本最多 8 次调用，超出部分**不审核**（命中记录中会出现 `<服务>_truncated`）；按字符硬切分，恰好跨越切分点的违规内容可能漏检。发送给任何第三方服务的单段文本上限为 256 KiB
- 阿里云返回的建议回复（`Advice`）、命中的风险词，腾讯云返回的关键词均被丢弃，不会出现在日志或响应中；被拦截时客户端只看到通用提示
- Presidio：官方镜像只带英文模型（`language` 默认 en），中文需要自行构建带中文模型与识别器的 analyzer 镜像；默认阈值 0.5 下不带上下文词的电话号码不会被检出（Presidio 给 0.4 分，带 “phone” 等上下文词时 0.75），可调低 `score_threshold`；anonymizer 使用其默认算子（替换为 `<实体类型>`），不支持自定义算子
- 流式输出：第三方服务每累计约 2 KiB 及流结束时各审核一次（审核最近 256 KiB），只能拦截不能脱敏；每次审核是一次同步的外部调用，会给该流增加相应延迟
- 第三方护栏是请求路径上的同步调用（每段被检查的文本一次），其延迟直接计入请求延迟；没有重试、熔断与结果缓存
- OpenAI Moderations 只在本地模拟服务上测试，未对真实 OpenAI 接口验证；只发送文本输入（不发送图片）
- 未实现百度文本审核
- **提示词管理**：与 LiteLLM 的差异——PATCH 不能改写模板（版本不可变）；请求引用不存在的提示词返回 404（LiteLLM 会不带模板继续），其他副本尚未同步的 10 秒内同样如此；缺少变量返回 400（Jinja 渲染为空）；模板语言是封闭子集，不做 HTML 转义；frontmatter 中只有白名单内的参数（temperature、max_tokens、tools、response_format 等）会被采用，参数名不在各家 API 之间转换；角色标记只有 `System:` / `User:` / `Assistant:`；版本寻址只认结尾的 `.v<数字>`；`prompt_label` 被接受但不起作用（与 LiteLLM 的注册表相同）。消息内容只支持字符串（无多模态）。`prompt_id` 在 Realtime、厂商直通、批处理输入文件、`count_tokens` 上既不展开也不拒绝。展开（含外部获取）发生在限流之前：`cache_ttl: 0` 的外部提示词每个请求都会触发一次外部获取。删除后以同名重建时版本号从 1 重新开始，旧调用日志中的（名称, 版本）可能指向不同的内容（审计日志记录了删除）。外部来源的 `provider_specific_query_params` 明文保存并对管理员可见。上限 500 个提示词、每个 100 个版本、单个版本 256 KiB。外部提示词服务只在本地模拟服务上测试；只在 SQLite 上做了端到端测试
- **运行时护栏注册表**：
  - 未实现 LiteLLM 的团队提交 / 审核流程（`/guardrails/register`、`/guardrails/submissions/*`）、控制台辅助接口（`/guardrails/ui/*`、`/guardrails/validate_blocked_words_file`；LiteLLM 的 `/guardrails/test_custom_code` 由 stllm 自己的 `/guardrails/custom_code/test` 代替，请求 / 响应形状不同）、`logging_only` 与 `pre_mcp_call` 等 mode（stllm 的护栏对 MCP 工具调用自动生效，不单独配置）；`during_call` 按 `pre_call` 处理（先检查、再调用上游，不并行）
  - LiteLLM 形态创建时 `default_on` 缺省为 false（与 LiteLLM 一致），配置文件形态缺省为 true
  - LiteLLM 护栏套件中的视频用例仍未运行：`/v1/videos` 已实现且提示词经过护栏（自有测试覆盖），但该用例要先注册一个 Vertex AI 部署，其 `vertex_project` / `vertex_location` 用 `os.environ/` 引用——stllm 不解析这两个字段里的环境变量引用，运行环境也没有 Vertex 凭据
  - **护栏策略**：未实现 LiteLLM 的策略管道（`pipeline`：按步骤、按通过 / 失败分支执行护栏；带 `pipeline` 的策略被 400 拒绝，`/policies/test-pipeline` 不存在）、策略模板与 AI 建议（`/policy/templates*`、`/policies/usage*` 等）、`/policies/attachments/estimate-impact`。与 LiteLLM 的差异：附件的 `priority` 只影响策略的排列顺序（护栏的执行顺序由护栏引擎固定：配置文件在前、数据库护栏按创建时间），不影响执行次序；`condition.model` 必须是合法的 RE2 正则（LiteLLM 对无法编译的模式退化为字面比较，stllm 在保存时拒绝，避免为 Python 正则引擎写的模式悄悄失效）；没有任何范围的附件被拒绝（LiteLLM 视为匹配全部请求），全局范围必须显式写 `scope: "*"`；模式里的 `*` 可以出现在任意位置（LiteLLM 只支持结尾）；团队维度同时匹配团队别名与团队 ID、模型维度同时匹配请求的模型名与解析到的模型组；策略不能改名；删除版本后版本号可能被复用；策略引用了未加载的护栏时请求被拒绝（LiteLLM 静默跳过）。**按标签限定的附件由调用方自填的请求标签触发**，调用方不带标签即可不触发，不能当作强制控制（强制控制请用团队 / 密钥 / 模型范围，或密钥 / 团队 `metadata.tags`）。删除策略时不会检查密钥 / 团队 `metadata.policies` 中的引用：仍绑定已删除策略的密钥 / 团队的请求会被拒绝（503），需由管理员修正绑定。策略版本上限 1000（每条策略 100 个版本）、附件上限 1000；跨副本同步延迟最长约 10 秒；晋升生效版本是两次写入（先写新版本、再降级旧版本），期间按 `production_at` 较新者生效。项目（project）不是策略的匹配维度。只在 SQLite 上做了端到端测试（复用 `stllm_docs` 表）
  - **`custom_code` 与 LiteLLM 的差异**：LiteLLM 用 RestrictedPython 执行完整的受限 Python 并提供 `http_get` / `http_post` / `http_request`；stllm 只支持上文列出的子集，**没有网络原语**（依赖外部服务判定的规则请改用 `webhook` 护栏），不支持 `while`、`try`、`class`、`lambda`、`import`、`set`、生成器与 `await`；正则是 RE2 而不是 Python `re`（不支持前后查找与反向引用；字面量模式在保存时报错，运行时动态拼出的非法模式按不匹配处理，与 LiteLLM 相同）；整数为 64 位（溢出是运行时错误，Python 为任意精度）。正则由 Python 语法翻译到 RE2：`\d \w \s` 保持 Python 的 Unicode 含义，但 **`\b` / `\B` 只按 ASCII 判定**（紧邻非 ASCII 字母数字处与 Python 结果不同，`detect_code` 因此对中文紧邻关键字的文本更容易判为代码）；无法忠实翻译的模式（如 `regex_replace` / `regex_find_all` 中可匹配空串的模式）被拒绝而不是近似执行，其中个别情形是与输入有关的运行时错误（按拦截处理）。`json_parse` 把孤立的代理项转义替换为 U+FFFD；`json_schema_valid` 只支持 `type` / `required` / `properties` / `items` / `additionalProperties` / `enum`，且未与 jsonschema 库做对照测试。`inputs` 与 `request_data` 只读。内存上限按累计分配量计（不回收），对大文本反复生成新字符串的规则会较早触发上限。规则**按每段文本各调用一次**（`inputs["texts"]` 只有一个元素；LiteLLM 把一次请求的全部文本一起传入），因此“跨多条消息统计”的规则写不出来；`inputs["tool_calls"]`、`inputs["images"]` 始终为空，`modify()` 只能改写文本（工具调用的管控请用 `tool_permission`）。`request_data` 只包含上文列出的字段。规则出错时调用方只看到通用提示，具体错误只在“试运行”中可见（运行期错误目前不写入日志详情）。保存了无法在当前版本编译的规则的数据库护栏会被跳过并告警（`active: false`）——若有策略引用它，相关请求被拒绝。未对 LiteLLM 文档中的全部示例逐一验证，见 `internal/guardrail/rulelang` 的包注释与测试
  - **Bedrock Guardrails 未对真实 AWS 账号验证**：按 AWS 文档实现，只在本仓库的模拟服务上测试（模拟服务用独立实现的验签逻辑校验 SigV4，并按固定规则返回 BLOCKED / ANONYMIZED）。未实现：AssumeRole / Web Identity / 实例角色等凭证来源（只支持静态密钥、临时密钥三元组与环境变量）、LiteLLM 的 `mask_request_content` / `mask_response_content` / `disable_exception_on_block` / `outputScope` 等参数（创建时按名称拒绝）、图片内容、上下文依据（contextual grounding）所需的 `qualifiers`、429 重试；每次调用上限 25,000 字符，超长文本拆成最多 8 次调用，其余部分不审核（命中记录出现 `bedrock_truncated`），拆分后需要脱敏时按失败处理（拦截）。非流式响应被脱敏时会对每段输出文本再调用一次 ApplyGuardrail
  - **整段缓冲的流式输出**（`bedrock`、`custom_code` 的响应阶段）：首字节延迟等于上游生成完成的时间；缓冲上限 8 MiB；`/v1/responses` 的流与带工具调用的流在需要改写时被拦截而不是改写；厂商直通路由不做整段缓冲（这两类护栏在直通流上每累计约 2 KiB 及结束时各判定一次，只能中断、不能改写）
  - `tool_permission` 的局限：按名称匹配，无法识别“换了名字的同一个工具”，白名单（`default_action: deny`）才是可靠配置；名称折叠只覆盖大小写、全角与不可见字符，不含形近字等其他 Unicode 兼容形式；正则为 RE2（不支持前后查找与反向引用，与 Python `re` 不同）；参数取值按 JSON 文本比较（布尔为 `true` / `false`，LiteLLM 为 Python 的 `True` / `False`）；托管工具（`web_search`、`code_interpreter` 等）由厂商在服务端执行，`post_call` 只能阻止结果返回、不能撤销已发生的执行，应在 `pre_call` 阶段禁止声明；Responses 与 Gemini 的流式响应不支持 `rewrite`（按拦截处理）；被拦截的原生 Responses 流的用量为估算值；流式判定信任上游按其 API 的标准 JSON 字段名输出；Realtime 的 WebRTC 通话（`/v1/realtime/calls`）事件不经过网关，受 `tool_permission` 约束的调用方会被拒绝（WebSocket 会话已支持，见 Realtime 一节）；厂商直通的流式输出不检查工具调用（见上）
  - 护栏执行信息在流式 `/v1/messages`、`/v1/responses` 中只通过响应头提供（不含流式输出阶段的结果）；语音转写的输出文本不经过输出护栏
  - 重命名或删除护栏不会检查 / 更新引用它的密钥：密钥上已不存在的护栏名称被忽略（该密钥不再受这条护栏保护）
  - 读取接口不返回任何密钥（LiteLLM 返回掩码值）；返回的 `litellm_params.guardrail` 是 stllm 的类型名（例如以 `litellm_content_filter` 创建的护栏读回为 `keyword`），厂商类护栏的字段位于各自的子对象中（`presidio: {...}`、`openai_moderation: {...}`）
  - `presidio` 的 `pii_entities_config` 只支持全部 MASK 或全部 BLOCK（stllm 没有按实体区分动作）；`litellm_content_filter` 只支持 `blocked_words`
  - PATCH 无法删除非密钥字段（JSON null 被忽略），可传空值或用 PUT 整体替换；`/guardrails/apply_guardrail` 只支持文本，需要 viewer 及以上（LiteLLM 允许任意密钥）
  - 数据库护栏数量上限 200；跨副本同步延迟最长约 10 秒，期间各副本生效的护栏集合可能不同；两个副本同时修改同一条护栏时后写入者生效
  - 判断“密钥字段”依据字段名（含 `key` 后缀、`secret`、`token`、`password`、`credential`、`authorization`，以及 `headers` 下的所有值），偏保守：个别非密钥字段（如 `access_key_id`）也不会被读回
  - 只在 SQLite 上做了端到端测试（复用已有的 `stllm_docs` 表，没有新的表结构变更）
- **密钥管理器**：Vault 仅支持 KV **v2**（KV v1 挂载点会得到“secret not found”）与 Token / AppRole 两种认证（不支持 Kubernetes、JWT、云厂商 IAM 等认证方式，也不支持动态密钥引擎如 database / aws 的租约管理）；只读取当前版本，不能指定版本号；`namespace` 仅在 Vault Enterprise / HCP 上有意义——社区版对 `X-Vault-Namespace` 请求头不报错也不生效（实测），因此该功能**未对真实的 Enterprise 命名空间验证**。阿里云 KMS 凭据管家按官方文档实现（V3 签名通过了官方文档的固定值示例，`GetSecretValue` 的请求 / 响应在本地模拟服务上由独立实现的验签逻辑校验），**未对真实阿里云账号验证**；默认接入点 `https://kms.<region>.aliyuncs.com` 未在所查阅的文档页中确认，专属 KMS 实例请用 `endpoint` 显式指定；参数放在查询串中（POST、空请求体）；不支持 RAM 角色 / ECS 实例角色自动取临时凭证（需自行提供 AK 或 STS 令牌）；未实现腾讯云 SSM。“保留最后一次有效值”意味着在管理器里**删除**密钥或吊销访问权限不会让正在运行的网关停止使用旧值，需重启网关（缓存只在进程内存中，不落盘，重启后重新“失败即拒绝”）。缓存按“管理器配置指纹”保存：修改管理器自身的配置（地址、令牌等）后重载会新建连接并丢弃旧缓存，此时管理器若不可达则重载失败、继续使用旧配置。每个管理器最多缓存 1024 条密钥。管理接口中只有模型与凭据库的 `api_key` 支持密钥管理器引用（`api_base`、MCP 上游凭证不支持；配置文件中的 `mcp_servers` 不受此限）。自动重载复用 `SIGHUP` 的重载逻辑，适用同样的“需重启项”。

## 目录结构

```
cmd/stllm            网关入口            cmd/mockllm      模拟上游（测试 / 压测）
cmd/stllm-bench      压测工具
internal/server      HTTP 数据面与管理面  internal/router   路由、重试、熔断、回退
internal/provider    上游 HTTP 客户端     internal/convert  OpenAI ⇄ Anthropic 协议转换
internal/auth        鉴权、预算           internal/ratelimit 限流
internal/store       SQLite / PostgreSQL / MySQL
internal/guardrail   内容护栏             internal/secure   加密、密钥、IP、SSRF
internal/guardrail/rulelang  custom_code 护栏的规则语言（Python 子集的解析器与沙箱解释器）
internal/policy      护栏策略解析（继承、条件、附件匹配）   internal/prompt  提示词模板引擎与外部提示词来源
internal/observe     记账、指标、告警、回调
internal/cache       响应缓存             internal/config   配置
internal/autoroute   自动路由（规则 / 复杂度 / 语义）
internal/otel        OTLP/HTTP 导出器（protobuf 编码、W3C trace context；oteltest：测试用接收器）
internal/secretmgr   密钥管理器（Vault、阿里云 KMS）   internal/sigv4   AWS SigV4 签名（S3 回调、Bedrock 共用）
internal/kafka       Kafka 生产者（标准库实现；kafkatest：测试用假集群）   internal/preset   厂商预置（地址、格式、文档出处）
internal/mcp         MCP 协议客户端、上游会话与健康状态（internal/mcp/mcptest：模拟 MCP 服务器）
internal/vectordb    网关托管向量库的后端（OpenSearch / Elasticsearch、Milvus REST v2、pgvector）与切块
```
