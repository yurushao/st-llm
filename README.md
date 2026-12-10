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
- OpenAI Realtime API：`/v1/realtime`（WebSocket 代理）、`/v1/realtime/client_secrets`、`/v1/realtime/calls`（WebRTC），见"Realtime API"
- 两种协议双向转换：文本、图片、工具调用、思考内容（`reasoning_content` ⇄ `thinking`）、用量
- 内置厂商预置：DeepSeek、阿里云百炼（通义）、智谱、月之暗面、火山方舟（豆包）、百度千帆、腾讯混元、MiniMax、硅基流动、阶跃星辰、零一万物、百川、讯飞星火、商汤；OpenAI、Anthropic、Azure、Gemini、OpenRouter、xAI、Mistral、Groq；Ollama、vLLM、Xinference 及任意 OpenAI / Anthropic 兼容服务；原生协议的 Gemini（`gemini_native`）、Vertex AI（`vertex_ai`）、AWS Bedrock（`bedrock`），见下节

**原生云厂商适配（Gemini / Vertex AI / Bedrock）**
- 在 OpenAI 兼容、Azure、Anthropic 之外新增两种上游协议（`format: gemini`、`format: bedrock`），以及 Claude 在 Vertex AI / Bedrock 上的两种 Anthropic 变体。**全部只在模拟上游上验证过，未对真实的 Google / AWS 服务验证**，见"已知限制"
- **Gemini 原生**（`gemini_native/<模型>`，API Key 走 `x-goog-api-key`）：`generateContent` / `streamGenerateContent?alt=sse`、向量 `batchEmbedContents`；`/v1/messages/count_tokens` 对 Gemini 模型调用上游 `countTokens` 取得精确值（其他模型仍为估算）。原有的 `gemini/` 预置不变，仍走 Google 的 OpenAI 兼容端点
- **Vertex AI**（`vertex_ai/<Gemini 模型>`；`vertex_ai/claude-*` 走 `rawPredict` / `streamRawPredict`，请求体带 `anthropic_version: vertex-2023-10-16`、不带 `model`）：服务账号密钥（RS256 JWT 换取访问令牌；令牌按凭据缓存、到期前 5 分钟后台刷新、并发请求合并为一次获取、令牌被提前吊销时自动重取并重试一次）；配置文件中的部署还可以使用网关进程自身的身份（`GOOGLE_APPLICATION_CREDENTIALS` 或 GCE / GKE 元数据服务）；区域端点与 `global` 端点；向量模型走 `:predict`
- **AWS Bedrock**（`bedrock/<模型 id 或 ARN>`）：Converse / ConverseStream（流式为 AWS event-stream 二进制帧，逐帧校验前导与整帧两级 CRC32，帧内异常事件按类型分类）；`bedrock/invoke/<Claude 模型>` 走 InvokeModel / InvokeModelWithResponseStream（`anthropic_version: bedrock-2023-05-31`，Anthropic 协议无损透传）；`mode: embedding` 的 Titan / Cohere 向量模型；鉴权为 SigV4（长期或临时凭证，可来自部署参数或——仅限配置文件中的部署——`AWS_*` 环境变量）或 Bedrock API Key（Bearer）；支持跨区域推理配置前缀（`us.` / `eu.` / `apac.` / `global.`）与 ARN（路径中按一个分段做百分号编码）
- 转换范围（均以 OpenAI Chat 为中间格式，Anthropic 客户端经既有的 Anthropic ⇄ OpenAI 转换到达）：系统提示词、多模态内容（图片 / 音频 / 文件，`data:` URL 内联，其他 URL 交给上游拉取；Bedrock 仅支持内联）、工具声明与调用（JSON Schema 自动裁剪为 Gemini 接受的子集；Gemini 3 的 thought signature 与接口签发的调用 id 编码在工具调用 id 里随客户端原样往返）、`tool_choice`、`response_format`（Gemini：`responseMimeType` / `responseSchema`；Bedrock：以工具调用实现 `json_schema`）、`reasoning_effort` / `thinking` ⇄ `thinkingConfig`（Gemini）或 `additionalModelRequestFields`（Bedrock），思考内容 ⇄ `reasoning_content` / `thinking`，安全设置 / 缓存内容 / guardrailConfig 等厂商字段透传，结束原因（SAFETY / RECITATION / guardrail_intervened → `content_filter`），用量（含缓存命中与思考 token）
- 与现有协议走同一条流水线：鉴权、护栏、缓存、路由重试 / 熔断 / 回退（可与 OpenAI、Anthropic 格式的部署混在同一个模型组里）、用量、计费、调用日志、`/v1/responses` 桥接、`/v1/messages` 客户端、`/v1/embeddings`、健康探测；Google（`google.rpc.Status`，含 `RetryInfo` 退避时间、`API_KEY_INVALID`）与 AWS（`x-amzn-ErrorType`）的错误按鉴权失败 / 限流 / 上下文超长 / 超时等归类
- 凭据安全：通过管理接口添加的模型，其 `vertex_credentials`、`aws_access_key_id`、`aws_secret_access_key`、`aws_session_token` 与 `api_key` 一样加密落库，任何接口都不返回；这类模型必须自带凭据，不能使用网关进程自身的云身份；`os.environ/` 引用仅主密钥可用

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
- 凭据：`Authorization` / `api-key` 请求头；浏览器无法给 WebSocket 设请求头，可把密钥放进子协议列表 `["realtime", "openai-insecure-api-key.<密钥>"]`（OpenAI 的约定）。网关只会选中 `realtime`，从不回显、记录或向上游转发携带凭据的那一项
- 临时会话令牌（浏览器 / 终端设备不应持有网关密钥）：后端用网关密钥调用 `POST /v1/realtime/client_secrets`（旧版 `POST /v1/realtime/sessions`、`/transcription_sessions` 同理），把返回的令牌交给浏览器。安全模型：
  - 上游用部署的长期密钥签发真正的临时密钥；长期密钥从不离开网关
  - 客户端拿到的**也不是**上游的临时密钥，而是网关令牌 `ek_stllm_…`：用网关 `secret_key` 做 AEAD 封装的 {上游临时密钥、签发密钥的哈希、模型、部署、过期时间}。若直接下发上游的临时密钥，持有者可以绕过网关直连上游——不计量、不受预算约束、无法吊销（LiteLLM 也是封装后下发）
  - 令牌只能在本网关使用（`/v1/realtime/calls` 与 WebSocket 路由），只能用于签发时的模型与部署，到期失效（取上游的过期时间，最长 2 小时），且每次使用都会按当前状态重新校验签发它的密钥（禁用 / 过期 / 删除 / IP 白名单 / 团队与用户状态）及其预算；令牌不能当作普通密钥调用其他接口，也不能再签发令牌
- WebRTC：`POST /v1/realtime/calls` 中转 SDP offer / answer（凭据为上述令牌 + `application/sdp`，或网关密钥 + `multipart/form-data` 的 `sdp` 与 `session`）。媒体流在客户端与上游之间直连、不经过网关，因此网关在中转成功后以观察者身份加入该通话在上游的事件通道（`?call_id=…`，使用部署密钥）来计量：按响应计费，密钥被吊销或预算耗尽时调用上游的 hangup 挂断通话。**网关无法观察的通话会被挂断并以 503 拒绝**（`realtime.meter_webrtc_calls: false` 可改为不计量直接放行）。`POST /v1/realtime/calls/{id}/hangup` 供通话的创建者或管理员挂断。通话不经过输入护栏（客户端事件不经过网关）
- 端点能力：`model_info.mode: realtime` 的部署只服务 Realtime 路由；未声明 mode 的 OpenAI / Azure 格式部署也可用于 Realtime（由上游决定模型是否支持）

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
  - **OpenAI Moderations 兼容接口**（`type: openai_moderation`；`POST {api_base}/moderations`；按接口返回的 `flagged` 判定，或按分类设置分数阈值）
- 第三方服务的共同行为：单次调用超时（默认 3 秒）；服务报错 / 超时默认**拦截**（`fail_open: true` 改为放行并记录 `<服务>_error`）；响应体大小有上限；错误信息与日志不含密钥、不含请求地址；命中记录只有分类名，不含命中原文
- **只把脱敏后的内容发给第三方**：护栏按配置顺序执行，后一个护栏拿到的是前一个处理后的文本。把内置 `pii`（`action: mask`）写在第三方服务之前，第三方服务收到的就是脱敏后的内容（有单元测试覆盖）
- 运行时护栏注册表（控制台之外的管理接口，路径与 LiteLLM 一致）：`GET /guardrails/list`（`/v2/guardrails/list`）、`POST /guardrails`、`GET /guardrails/{id}`（`/info`）、`PUT|PATCH|DELETE /guardrails/{id}`、`POST /guardrails/apply_guardrail`（`/apply_guardrail`，对一段文本试运行某个护栏）。请求体可用 LiteLLM 的形态（`litellm_params.guardrail` = 类型，`mode` = `pre_call` / `post_call` / `during_call`，`default_on`，其余为该类型的字段）或配置文件 `guardrails:` 条目的形态（`type`、`stage`、`action` …）
- 护栏定义保存在数据库中（加密落库的密钥字段与厂商密钥同一套算法），接收写入的副本立即生效，其他副本在 10 秒内同步；配置重载不会丢失运行时护栏。生效顺序：配置文件中的护栏在前，数据库中的护栏按名称排序在后
- **写在配置文件 `guardrails:` 里的护栏归配置文件所有**：接口中可见（`guardrail_definition_location: config`），修改 / 删除被拒绝（400，指明名称），名称不能被运行时护栏占用
- 密钥类字段（`api_key`、`access_key_*`、`secret_*`、`token`、所有请求头的值等）任何接口都不返回（包括掩码形式），读取时只在 `secret_fields` 中列出字段路径；更新时未提供的密钥保持原值，传空字符串表示删除；**更新改变了护栏的访问地址时必须重新提供密钥**（已保存的密钥不会被带到新地址）
- 通过接口创建的护栏按不可信输入处理：不能读取本地文件（`keyword_files` 等被拒绝）；地址与模型 `api_base` 适用同一 SSRF 策略（保存时校验 + 每次拨号复核，不跟随重定向，不走环境变量中的出站代理）；`os.environ/` 引用仅主密钥可用、只能出现在密钥字段与地址字段、不可引用网关自身密钥
- 某条数据库护栏无法加载（例如 `secret_key` 变更后无法解密）时只跳过这一条并记录告警，其余护栏与请求不受影响；`/guardrails/list` 中该条 `active: false`
- 写入需要管理员（admin），读取与试运行需要只读管理员（viewer）及以上；创建 / 修改 / 删除均写审计日志（不含密钥）
- LiteLLM 护栏类型的对应关系：`presidio`（`presidio_analyzer_api_base` / `presidio_anonymizer_api_base` / `presidio_language` / `pii_entities_config`）、`openai_moderation`（`api_base` / `api_key` / `model`）、`litellm_content_filter` 的 `blocked_words`（转换为 stllm 的 `keyword` 护栏）；`tool_permission` 与 `block_code_execution`（字段名与 LiteLLM 相同，见下）；stllm 自有类型（`pii`、`keyword`、`regex`、`webhook`、`aliyun_text_moderation`、`tencent_text_moderation`）直接可用。没有对应实现的 LiteLLM 护栏（`bedrock`、`lakera`、`custom_code` 等）返回 400，不会被静默接受
- 控制台“安全护栏”页：列出配置文件与注册表中的护栏，创建 / 编辑 / 删除注册表护栏（敏感词、PII、正则、工具权限的规则编辑器、代码执行拦截；其他类型按 JSON 定义编辑），并可对任一护栏“试一试”（文本，或工具名 + 参数）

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

## 已知限制

- **数据库验证范围**：存储层测试套件（含从上一版本表结构升级的测试：按上一版本的列清单写入数据后执行迁移）在 SQLite、PostgreSQL 14 与 MySQL 8.4 的真实实例上通过。本版本的表结构变更（版本 6：项目表、密钥与每日汇总的项目列、调用日志的项目 / 会话 / 路由决策列）只做了这一种升级验证，未再用上一版本的二进制建库后由本版本接管。其他版本（如 MySQL 5.7、MariaDB、PostgreSQL 12 及更早）未验证。
- **未对真实厂商 API 做联调**：协议转换、错误分类基于各家公开文档与模拟上游测试；厂商预置地址中零一万物未能验证连通。
- **原生云厂商适配（Gemini 原生 / Vertex AI / Bedrock）与厂商直通路由没有任何真实服务的验证证据**：
  - 全部测试都跑在本仓库的模拟上游上（`internal/mockllm`：按官方文档编写、对请求做严格校验的假服务，包括 Vertex 的令牌端点与一个独立于网关签名代码实现的 SigV4 验签器）。SigV4 签名另用 AWS 公布的向量验证（签名文档中的 IAM ListUsers 示例的规范请求 / 待签字符串 / 签名，以及 aws-sig-v4-test-suite 的 7 个用例）。event-stream 解码器、Gemini 与 Bedrock 转换器各做过约 25 秒的模糊测试。
  - 原计划用 TokenJet 聚合服务验证 Gemini 原生协议：其模型列表把 Gemini 模型标为支持 `gemini` 端点类型，但该服务实际不开放原生接口（其文档写明"Gemini 原生协议暂不支持"，试过的 14 个路径均返回 404），因此 Gemini 原生适配同样没有真实服务证据。没有 AWS 与 Google Cloud 凭据，Bedrock 与 Vertex AI 未做任何真实调用。
  - 未能从官方文档核实、按既有认知实现的细节：Gemini 3 对缺失 thought signature 的函数调用返回 400，以及绕过值 `skip_thought_signature_validator`（按 base64 发送，与 LiteLLM 相同）；Gemini 流式响应中函数调用整块到达、最后一块携带完整用量；`functionCall.id` 在 Vertex 上不被接受（网关从不向 Vertex 发送）；`batchEmbedContents` 的请求 / 响应结构（文档现以 `embedContentConfig` 描述 `embedContent`）；Vertex 上 Claude 的 `anthropic-beta` 请求头；Bedrock Converse 的 `inputTokens` 不含缓存 token、`bytes` 字段为 base64、流式增量中 reasoningContent / toolUse 的结构、`amazon-bedrock-invocationMetrics`、`X-Amzn-Bedrock-Input-Token-Count` 响应头、SigV4 服务名 `bedrock`、Nova 的 `reasoningConfig`、Cohere v4 的 `output_dimension`；AWS / Google 各错误的具体文案（分类依据状态码、`error.status` 与 `x-amzn-ErrorType`，文案只用于上下文超长的识别）。
  - 未实现：AWS 的 AssumeRole / Web Identity / 实例与容器角色（IMDS、ECS）/ 共享配置文件凭证（只支持静态密钥、临时密钥三元组、环境变量与 Bedrock API Key；临时凭证不会自动续期）；Google 的 `authorized_user`、`external_account`（工作负载身份联合）凭据与 Vertex express-mode API Key；凭据库（`/credentials`）不能保存 AWS / Vertex 凭据；Gemini Files API 上传、上下文缓存的创建（可经直通路由调用）；Bedrock 上非 Claude 模型的 InvokeModel 对话（请用 Converse）、Bedrock 的 http(s) 图片地址（需内联）、`response_format: json_object`；Gemini / Bedrock 的图片生成、语音、重排接口；Vertex 上除 Gemini 与 Claude 之外的合作伙伴模型。
  - 行为上的取舍：Gemini 工具调用 id 内嵌 thought signature，可能长达数百字节以上，同一会话之后若回退到对工具调用 id 有长度限制的厂商（如 OpenAI 限 40 字符）会被拒绝；Anthropic 客户端经 OpenAI 中间格式到达 Bedrock Converse 时，带签名的 thinking 块不会回传（需要完整保真时请用 `bedrock/invoke/`，它不经过转换）；Gemini 提示词被安全策略拦截时返回 200 且 `finish_reason: content_filter`，不触发内容策略回退；Titan 向量每条输入一次调用（并发 8，单次请求最多 256 条）。
- **厂商直通路由**：不走响应缓存、不做跨模型回退；输出护栏只能拦截不能脱敏（非流式整体拦截，流式在违规片段写出前中断连接，客户端看到的是被截断的流）；请求体不是 JSON 对象时（如文件上传）不经过输入护栏；使用 AWS SDK 时网关只取签名中的 Access Key Id 作为网关密钥，不校验客户端签名；Gemini 不带 `alt=sse` 的流式（JSON 数组）会原样流式回传，但用量在结束后才解析且超过 16 MiB 时改为估算；通过名称匹配厂商模型 id 时不支持通配部署；直通路由下 Vertex 访问令牌被提前吊销不会自动重试；只支持 GET / POST / DELETE；`/gemini/...` 直通路由只能到达 Gemini 格式的部署（要让 Gemini 客户端使用其他厂商的模型，请用根路径上的 Google 原生接口）；不带模型名的账号级请求默认仅限管理员（LiteLLM 对任意密钥开放；可用 `general.passthrough_account_resources` 放宽）。
- **Google 原生客户端接口**：转换方向（Gemini 请求 → 其他厂商）对真实上游验证过（见上表），Gemini 上游的原样转发方向只在模拟上游上验证。思考内容只有上游以 `reasoning_content` 返回时才有 `thought` part（对 TokenJet 的 Claude 与 Gemini OpenAI 兼容端点，请求了 `includeThoughts` 但没有返回思考文本；后者返回了 `thoughtsTokenCount`）。`thinkingBudget: 0` / `-1` 对非 Gemini 上游不产生任何参数（使用上游默认）。多候选（`candidateCount > 1`）映射为 `n`，未对真实上游验证。模型历史中由模型生成的媒体 part 不会转给非 Gemini 上游。不支持 `:generateAnswer`、`:predict`、Files / 缓存 / 批处理等资源接口（请用 `/gemini/...` 直通）、`v1alpha` 路径与 Live API。
- **Realtime API 没有真实 OpenAI / Azure 服务的验证证据**（无账号）：全部验证针对本仓库的模拟上游（`internal/mockllm/realtime.go`，一个真实的 RFC 6455 服务端）进行，另用独立实现的客户端（Python `websockets` 17.4）驱动网关验证了互操作。按文档实现、未能实测的细节：上游临时密钥（`ek_…`）可用于 `Authorization: Bearer` 方式的 WebSocket 连接；`response.done` 的 `usage.input_tokens` 包含缓存 token、`input_token_details.audio_tokens` 包含缓存音频 token；`?call_id=` 事件通道对部署密钥开放且通话结束时由上游关闭；`/v1/realtime/calls` 的 `Location` 头格式；Azure 的 `/openai/v1/realtime?model=<部署名>` 路径与 `api-key` 头。其他限制：未实现 translation 会话（`/v1/realtime/translations/*`）、GPT-Live（`/v1/live/*`）、Vertex AI Live、SIP 通话的 accept / refer / reject；转录用量仅 token 型计费，按时长（`seconds`）返回的转录用量不计费（`model_info` 没有按秒单价）；转录事件的 token 按会话所用部署的单价计，而非转录模型自己的单价；配置了出站代理（`proxy`）的部署不能用于 Realtime（WebSocket 不会绕过代理直连，直接拒绝）；经 JWT / SSO 身份建立的会话只定期复查预算，不能复查身份本身，且这类身份不能签发会话令牌；输出护栏不适用；WebRTC 通话不经过输入护栏；多副本时会话与通话观察者都在处理该请求的副本上，`/calls/{id}/hangup` 必须打到同一副本；每个会话在网关上占用 3 个 goroutine（两个方向的转发与一个监督）。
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
- **与 LiteLLM 的有意差异**：上游不可达时返回 502（LiteLLM 为 500；502 更准确，OpenAI / Anthropic SDK 对两者同样重试）；权重为 0 的部署在**所有**路由策略下都只作备份（LiteLLM 仅在 simple-shuffle 下如此）；部署级 TPM / RPM 上限在所有路由策略下都强制执行；删除用户会同时删除其名下密钥（保留墓碑记录），仍有团队的组织不能删除。
- **与 LiteLLM 相比未实现**：LiteLLM 控制台的用户名密码登录与其会话令牌（`/v2/login`、`litellm_login_` 令牌）、JWT 到密钥的映射表（`/jwt/key/mapping`）、工具 / 工作流清单（`/v1/tool/list`、`/v1/workflows`）、GDPR 合规检查接口（`/compliance/gdpr`）、回调日志回放（`/v1/rust_control_plane/logs`）、`/spend/capture_rate` 对 Bedrock / Azure / Vertex 账单接口的读取（仅 OpenAI，其余厂商手工填入账单金额）、团队级的 `router_settings`（密钥级仅标签路由开关生效）、自动路由中的 adaptive / quality / switchyard 路由与 `/auto_router/*` 管理接口、项目级 `budget_id` / `model_max_budget` / `object_permission` / `guardrails`、凭据库中 api_key / api_base / api_version 之外的字段（AWS、Vertex 等凭据）、经 Redis 跨副本共享的熔断状态、Redis 中的消费计数器、LiteLLM 护栏注册表中的团队提交 / 审核流程与策略（`/guardrails/register`、`/guardrails/submissions`、`/policies`；护栏本身可通过 `/guardrails` 在运行时管理，见上）、LiteLLM 的提示词管理（prompt management，本版本未实现）。逐项对照见 [`conformance/README.md`](conformance/README.md)。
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
- **OpenTelemetry**：GenAI 语义约定目前处于 Development 状态（属性名取自 2026-12-10 的 `open-telemetry/semantic-conventions-genai` 文档），后续可能变更。只支持 OTLP/HTTP + protobuf（不支持 gRPC 与 OTLP/JSON）。span 由调用日志行在后台生成：流式请求的上游尝试 span 只覆盖到上游返回响应头为止（之后的流式输出由根 span 覆盖）；流式输出护栏、自动路由的辅助调用、对话内 MCP 工具循环没有单独的子 span（MCP 工具调用是各自独立的 trace，不挂在对话的 trace 下）；不导出 `gen_ai.response.finish_reasons`；`/v1/responses`、`/v1/embeddings` 等接口有根 span 与上游尝试 span，但没有护栏 / 缓存子 span；根 span 的 `gen_ai.request.model` 是实际提供服务的模型组（发生回退时与请求的模型不同，原模型见 `stllm.fallback_from`）；`gen_ai.provider.name` 仅对 azure / bedrock / vertex 映射为约定中的标准值，其余为 stllm 的厂商预置名。从磁盘缓冲回放的调用记录（数据库写入跟不上时）不带子 span 与调用方的 trace 上下文，以请求 ID 派生的 trace id 导出为单个 span。指标的 token 计数不区分模态（`gen_ai.token.modality=unknown`）。采样决定在请求开始时做出，发往上游的 `traceparent` 采样标志以它为准——因失败而被补导出的 trace，上游看到的标志仍是“未采样”。每个请求最多 64 个子 span；队列满时丢弃最新的 span（只在停机日志中汇总，暂无 Prometheus 指标）。配置修改需重启。已对真实的 OpenTelemetry Collector 与 Jaeger 验证（见下表），未对任何商业 APM / 云厂商的 OTLP 入口验证。
- **Langfuse（OTLP）回调未对真实 Langfuse 验证**：依据 Langfuse 文档实现（入口路径、`x-langfuse-ingestion-version: 4`、`langfuse.*` 属性映射），只在本地 OTLP 接收器上测试；自建 Langfuse v3 需要 ClickHouse、PostgreSQL、Redis、对象存储等六个容器，本次因测试机 Docker 磁盘空间不足未启动。认证方式：配置了 `public_key` 时用 HTTP Basic（public_key:secret_key），否则用文档当前示例的 `Authorization: Bearer <secret_key>` + `langfuse-project-id`；两种方式在真实服务上是否都被接受未验证。该回调忽略采样比例，导出每一个请求。
- **语义缓存**：只用于 `/v1/chat/completions` 与 `/v1/messages`；相似度只比较最后一条用户消息，多轮对话只有在此前的全部轮次完全相同的情况下才可能命中；相似度由向量模型决定，阈值过低会把“相似但答案不同”的提问当作命中（默认 0.95，请按所用向量模型调校）；每次查找最多比较同一分区内最新的 `max_scan` 条（默认 1000），更早的条目不参与；索引只保存“向量 → 精确缓存键”，回答本身在精确缓存里，回答过期或被淘汰后对应的索引条目视为未命中；开启输出护栏时回答不进缓存，因此也不会有语义命中；向量调用走路由器的部署级限流，但不计入调用方自己的 RPM；相似度没有独立的日志列，记录在 `route_info` 中。Redis 后端把向量存为 Redis 列表、由网关逐条比较（每次查找传输该分区全部向量，最多 `max_scan` × 维度 × 4 字节），**没有使用** Redis 的向量检索命令（RediSearch `FT.SEARCH` / Redis 8 向量集合只做探测并写入启动日志）；内存后端的索引为各副本独立。只在模拟向量模型（词袋哈希）上验证，未对真实向量模型验证命中质量。
- **日志回调的投递语义**：回调是"尽力而为"的旁路，不是计费依据（计费以数据库为准）。回调队列满、目的端长时间不可用或进程被强杀时记录会丢失（计入 `sink_dropped` / `sink_errors` 指标与日志）；S3 回调未上传的数据只在内存中，进程异常退出即丢失，正常停机时最多等待约 20 秒做最后一次上传。Elasticsearch / S3 之外的回调重试可能产生重复记录（可按 `request_id` 去重）。
- **S3 回调**：对象键按**对象开始写入时的 UTC 小时**分区，而不是每条日志自身的时间；不做启动时的桶存在性检查（桶不存在时表现为运行期上传失败日志）；不使用分片上传（单对象大小由 `max_size_mb` 控制）；阿里云 OSS、腾讯云 COS、AWS S3 未用真实账号验证（它们与 MinIO 使用相同的 SigV4 PutObject，OSS / COS 需虚拟主机风格，网关按域名后缀自动选择）。
- **阿里云 SLS 回调**：按官方文档（请求签名、公共请求头、PutLogs）与官方 Go SDK 的 `log.proto` 字段号实现，**仅在本地模拟服务上验证**（模拟服务独立复算签名并解码 protobuf），未对真实 SLS 账号验证；只实现 V1 签名（hmac-sha1）与 deflate 压缩（lz4 / zstd 不在标准库内）；写入方式固定为负载均衡写入（`/shards/lb`）。
- **Datadog 回调**：按官方 API 文档实现，**仅在本地模拟服务上验证**，未对真实 Datadog 账号验证；`timestamp` / `status` 作为普通属性发送，是否被识别为日志时间与级别取决于 Datadog 侧的管道配置（未验证）；未实现 LLM Observability。
- **Elasticsearch / OpenSearch 回调**：已在真实 OpenSearch 2.19.1 上验证；**未在真实 Elasticsearch 上验证**（`_bulk` 协议相同）；不创建索引模板 / ILM 策略（字段映射由服务端动态推断，建议自行配置模板）；未实现 AWS OpenSearch Service 的 SigV4 认证。
- **未实现 Kafka 回调**：Kafka 协议（元数据发现、分区 leader 路由、RecordBatch v2 + CRC32C、SASL / TLS、重平衡与重试语义）在不引入客户端库的前提下无法可靠实现。需要进 Kafka 时可用 `file` 回调 + Filebeat / Vector，或 `webhook` 回调对接 Kafka REST Proxy。
- **阿里云、腾讯云内容安全未对真实账号验证**：按官方文档实现，签名算法分别复现了官方文档中的示例值（阿里云 V3 签名示例、腾讯云签名方法 v3 示例），接口调用只在本地模拟服务上测试（模拟服务用独立代码重新计算并校验签名）。阿里云默认使用的 V1 签名（HMAC-SHA1）文档没有给出可复现的示例值，只由模拟服务校验；业务参数放在 POST 表单体中发送（产品文档示例放在查询串中），真实服务是否接受未确认。上线前请用真实账号走通一次
- 阿里云 / 腾讯云 / OpenAI Moderations 不返回脱敏文本，`action` 只能是 block 或 log（配置 mask 会在加载时报错）
- 单次调用的长度上限靠拆分处理：阿里云按 2000（输入）/ 5000（输出）字符、腾讯云按 10000 字符拆分并发调用，每段文本最多 8 次调用，超出部分**不审核**（命中记录中会出现 `<服务>_truncated`）；按字符硬切分，恰好跨越切分点的违规内容可能漏检。发送给任何第三方服务的单段文本上限为 256 KiB
- 阿里云返回的建议回复（`Advice`）、命中的风险词，腾讯云返回的关键词均被丢弃，不会出现在日志或响应中；被拦截时客户端只看到通用提示
- Presidio：官方镜像只带英文模型（`language` 默认 en），中文需要自行构建带中文模型与识别器的 analyzer 镜像；默认阈值 0.5 下不带上下文词的电话号码不会被检出（Presidio 给 0.4 分，带 “phone” 等上下文词时 0.75），可调低 `score_threshold`；anonymizer 使用其默认算子（替换为 `<实体类型>`），不支持自定义算子
- 流式输出：第三方服务每累计约 2 KiB 及流结束时各审核一次（审核最近 256 KiB），只能拦截不能脱敏；每次审核是一次同步的外部调用，会给该流增加相应延迟
- 第三方护栏是请求路径上的同步调用（每段被检查的文本一次），其延迟直接计入请求延迟；没有重试、熔断与结果缓存
- OpenAI Moderations 只在本地模拟服务上测试，未对真实 OpenAI 接口验证；只发送文本输入（不发送图片）
- 未实现百度文本审核
- **运行时护栏注册表**：
  - 未实现 LiteLLM 的团队提交 / 审核流程（`/guardrails/register`、`/guardrails/submissions/*`）、控制台辅助接口（`/guardrails/ui/*`、`/guardrails/validate_blocked_words_file`、`/guardrails/test_custom_code`）、策略（`/policies`）、`logging_only` 与 `pre_mcp_call` 等 mode（stllm 的护栏对 MCP 工具调用自动生效，不单独配置）；`during_call` 按 `pre_call` 处理（先检查、再调用上游，不并行）
  - LiteLLM 形态创建时 `default_on` 缺省为 false（与 LiteLLM 一致），配置文件形态缺省为 true
  - 未实现：`/policies`（护栏策略及其按团队 / 密钥 / 模型 / 标签的挂载与继承）、`custom_code` 护栏（需要沙箱解释器）、Bedrock 护栏、`/v1/videos`
  - `tool_permission` 的局限：按名称匹配，无法识别“换了名字的同一个工具”，白名单（`default_action: deny`）才是可靠配置；名称折叠只覆盖大小写、全角与不可见字符，不含形近字等其他 Unicode 兼容形式；正则为 RE2（不支持前后查找与反向引用，与 Python `re` 不同）；参数取值按 JSON 文本比较（布尔为 `true` / `false`，LiteLLM 为 Python 的 `True` / `False`）；托管工具（`web_search`、`code_interpreter` 等）由厂商在服务端执行，`post_call` 只能阻止结果返回、不能撤销已发生的执行，应在 `pre_call` 阶段禁止声明；Responses 与 Gemini 的流式响应不支持 `rewrite`（按拦截处理）；被拦截的原生 Responses 流的用量为估算值；流式判定信任上游按其 API 的标准 JSON 字段名输出；Realtime API（WebSocket）的工具声明与函数调用**不经过** `tool_permission`；厂商直通的流式输出不检查工具调用（见上）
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
internal/observe     记账、指标、告警、回调
internal/cache       响应缓存             internal/config   配置
internal/autoroute   自动路由（规则 / 复杂度 / 语义）
internal/otel        OTLP/HTTP 导出器（protobuf 编码、W3C trace context；oteltest：测试用接收器）
internal/secretmgr   密钥管理器（Vault、阿里云 KMS）   internal/sigv4   AWS SigV4 签名（S3 回调、Bedrock 共用）
internal/mcp         MCP 协议客户端、上游会话与健康状态（internal/mcp/mcptest：模拟 MCP 服务器）
```
