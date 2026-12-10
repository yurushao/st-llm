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
- 两种协议双向转换：文本、图片、工具调用、思考内容（`reasoning_content` ⇄ `thinking`）、用量
- 内置厂商预置：DeepSeek、阿里云百炼（通义）、智谱、月之暗面、火山方舟（豆包）、百度千帆、腾讯混元、MiniMax、硅基流动、阶跃星辰、零一万物、百川、讯飞星火、商汤；OpenAI、Anthropic、Azure、Gemini、OpenRouter、xAI、Mistral、Groq；Ollama、vLLM、Xinference 及任意 OpenAI / Anthropic 兼容服务

**路由与高可用**
- 五种策略：加权随机、最少并发、最低延迟、按用量、按成本；`order` 优先级分层
- 重试（指数退避 + 抖动）、按部署熔断冷却、部署级 RPM / TPM / 并发上限；可按部署覆盖冷却时长与容错次数（`cooldown_time`、`allowed_fails`、`allowed_fails_policy`）
- 仅作备份的部署（`weight: 0`）：同组仍有带权重的部署可用时不会被选中
- 回退链：通用回退、上下文超长回退、内容策略回退、默认回退；请求级 `fallbacks` / `context_window_fallbacks` / `content_policy_fallbacks` / `num_retries`（调用方指定的回退模型受其密钥的模型权限约束）
- 模型别名与通配路由（`siliconflow/*`）；超时与流式空闲超时；可选后台探活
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
- 调用日志（可按网关请求 ID 或客户端看到的响应 ID `chatcmpl-…` / `msg_…` / `resp_…` 查询，可按标签、客户过滤）、汇总报表、审计日志（`/audit/logs`，另提供 LiteLLM 形态的 `/audit`）；Prometheus 指标 `/metrics`
- 可选的按密钥指标（`logging.metrics_per_key: true`，默认关闭）：在 `stllm_*` 之外额外导出 LiteLLM 同名指标（`litellm_spend_metric_total`、`litellm_requests_metric_total`、`litellm_total_tokens_metric_total`、剩余预算 gauge 等），便于沿用现有 LiteLLM Grafana 看板；序列数有上限（`metrics_max_series`，超出部分并入 `other`）
- 会话视图：请求可以标明所属会话（`X-Stllm-Session-Id` / `X-Litellm-Session-Id` 请求头、请求体 `metadata.session_id` / `litellm_session_id`，以及 Claude Code、Codex 等客户端自带的会话标记，来源与 LiteLLM 相同）；会话 ID 记入调用日志，可按会话汇总（`GET /spend/sessions`、控制台“会话”页面）与逐条查看（`/spend/logs/session/ui`、`/spend/logs?session_id=`）。网关不自行生成会话 ID
- 健康探测入账：`GET /health`（可用 `?model=` 只探测一个模型）与后台探活的每次探测写一条调用日志，记在服务账号 `litellm-internal-health-check` 名下（密钥、别名与标签均为该名称），不计入任何密钥 / 团队 / 用户 / 客户的消费与预算，便于把探测产生的厂商费用与业务费用分开；`router.health_check_spend_logs: false` 可关闭
- 消费捕获率（`GET /spend/capture_rate`）：把网关记录的某厂商消费与该厂商账单对比。账单金额可手工填入（`billed_amount`，适用于所有厂商），`provider=openai` 时也可由网关用 `OPENAI_ADMIN_KEY` 读取 OpenAI 组织 Costs API
- 用量报表：按标签（`/spend/tags`）、按日活动（`/user|team|tag|customer/daily/activity`）、消费报告（`/global/spend/report`）、费用试算（`/spend/calculate`）。报表读取与调用日志同事务维护的每日汇总表，不扫描日志表
- 告警推送：飞书、钉钉、企业微信、通用 Webhook（预算阈值、部署熔断、请求失败、护栏拦截）
- 日志回调：JSONL 文件（供 Filebeat / SLS / ELK 采集）、Webhook、Langfuse（旧版 ingestion 接口）

**内容安全**
- PII：手机号、身份证（校验位）、银行卡（Luhn）、邮箱、IPv4、护照、统一社会信用代码、车牌、各类密钥；可脱敏、拦截或仅记录
- 敏感词：Aho-Corasick 自动机，支持十万级词库与全半角、零宽字符、分隔符干扰归一化
- 自定义正则、外部内容安全 Webhook；输入与输出两个阶段；可按密钥启用

**缓存**
- 响应缓存（内存 LRU 或 Redis），默认按密钥隔离，流式请求可由缓存回放，请求级 `cache: {"no-cache": true}`

**MCP 网关**
- 把多个上游 MCP 服务器聚合成一个入口：客户端连接 `/mcp`（Streamable HTTP；也支持 `/mcp/<服务>[,<服务>]`、`/<服务>/mcp` 与 `x-mcp-servers` 请求头限定范围），工具名统一加前缀 `<别名>-<工具名>`，`tools/call` 按前缀路由到对应上游
- 协议版本：握手时代 2024-11-05 / 2025-03-26 / 2025-06-18 / 2025-11-25（`initialize`、可选的 `Mcp-Session-Id`、`MCP-Protocol-Version`）与无状态的 2026-07-28（每个请求自带 `_meta` 版本、`Mcp-Method` / `Mcp-Name` 请求头、`server/discover`），同一端点按请求自动区分；仅声明 `tools` 能力
- 上游：Streamable HTTP（自动回退到旧版 HTTP+SSE）或 `sse`；每个"上游 + 凭证"一个会话，会话失效（404）自动重新握手；`tools/list` 带 TTL 缓存与并发合并，收到 `notifications/tools/list_changed` 即失效；连续失败后冷却、到期自动恢复；超时、取消通知、响应大小上限
- 注册方式：配置文件 `mcp_servers:` 或运行时管理接口 `/v1/mcp/server`（路径与 LiteLLM 一致），上游凭证（Bearer / API Key 请求头 / 自定义静态请求头）加密落库，任何读取接口都不返回
- 权限：与数据面相同的凭证（虚拟密钥、JWT、主密钥）；按密钥 / 团队 / 组织配置可用的服务器、访问组、单个工具与工具集（LiteLLM 的 `object_permission`：`mcp_servers`、`mcp_access_groups`、`mcp_tool_permissions`、`mcp_toolsets`），默认拒绝；无权使用的工具在 `tools/list` 中不出现，调用它得到的错误与"工具不存在"完全相同
- 治理：工具调用计入密钥 / 团队 / 组织的 RPM；工具可设单次费用（`cost_per_call`）并受预算约束；工具参数走输入护栏、工具返回走输出护栏并可设大小上限（`max_result_kb`）；每次 `tools/call` 写一行消费日志（`endpoint=mcp_tool_call`，含服务器、工具名、耗时、状态、费用）；上游故障走告警；管理操作写审计日志
- 调用方自带上游凭证：`x-mcp-<别名>-authorization`（以及该服务器 `extra_headers` 列出的请求头）；网关凭证永不转发给上游
- 在对话中使用：`/v1/chat/completions` 与 `/v1/responses` 的 `tools` 里写 `{"type": "mcp", "server_url": "litellm_proxy", "require_approval": "never"}`，网关注入调用方可用的 MCP 工具并在服务端执行工具循环（有轮数与总时长上限）；不写 `"never"` 时只注入工具，由客户端自己执行
- REST 桥：`GET /mcp-rest/tools/list`、`POST /mcp-rest/tools/call`（LiteLLM 兼容）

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

## 已知限制

- **数据库验证范围**：存储层测试套件（含从上一版本表结构升级的测试：按上一版本的列清单写入数据后执行迁移）在 SQLite、PostgreSQL 14 与 MySQL 8.4 的真实实例上通过。本版本的表结构变更（版本 6：项目表、密钥与每日汇总的项目列、调用日志的项目 / 会话 / 路由决策列）只做了这一种升级验证，未再用上一版本的二进制建库后由本版本接管。其他版本（如 MySQL 5.7、MariaDB、PostgreSQL 12 及更早）未验证。
- **未对真实厂商 API 做联调**：协议转换、错误分类基于各家公开文档与模拟上游测试；厂商预置地址中零一万物未能验证连通。
- **告警与回调未对真实服务验证**：飞书、钉钉、企业微信按官方文档实现并用本地 mock 校验签名；Langfuse 使用其旧版 ingestion 接口，新版可能已停用。
- **Token 估算**：上游不返回用量时按字符估算（非分词器），`/v1/messages/count_tokens` 同为估算值。
- **流式输出护栏只能拦截不能脱敏**；流式中超过约 1 KiB 的敏感片段可能漏检。
- **熔断状态、管理面登录节流为各副本独立**；限流在 Redis 故障时默认退化为各副本本地限流。
- **钉钉 / 飞书 / 企业微信登录未对真实服务验证**：三种控制台登录依据各厂商官方文档实现，目前只在本地模拟服务（fake server）上通过测试，尚未在真实的钉钉 / 飞书 / 企业微信环境中验证，上线前请在测试企业中完整走通登录、权限白名单和部门映射。已知限制：飞书使用文档标注为"历史版本"的 `authen/v2/oauth/token` 与 `tenant_access_token/internal` 接口（新版 v3 接口未实现）；钉钉通讯录查询使用旧版 `oapi.dingtalk.com`（`gettoken`、`topapi`）接口；企业微信不获取手机号 / 邮箱等敏感信息（需成员 OAuth2 手动授权，未实现）；部门白名单与团队映射只匹配成员的直属部门，不展开上级部门；登录 state 的"一次性"在单个网关进程内保证，多副本部署时依赖厂商授权码的一次性。
- **MCP 网关的范围**：仅 `tools`（不代理 prompts / resources / sampling / elicitation / tasks）；不支持 stdio 上游与 OAuth2 上游认证（仅静态凭证或调用方自带凭证）；`/mcp` 的响应始终是单个 JSON（不开服务端推送流，`GET` 返回 405，不转发进度通知）；不支持 JSON-RPC 批量请求；对 2026-07-28 上游不订阅 `subscriptions/listen`（工具列表靠 TTL 刷新）；网关签发的会话 ID 是自包含的签名令牌，任一副本可校验，但 `DELETE` 只在处理它的副本上吊销；工具描述原样转发（仅限长，可用 `tool_name_to_description` 覆盖）；通过接口添加的上游不走环境变量中的出站代理；对话中的工具循环在 `stream: true` 时先完成循环再把最终结果以流的形式一次性送出；Anthropic 格式的 `/v1/messages` 不支持挂接网关 MCP 工具；控制台尚无 MCP 页面（管理接口完整可用）。已用官方 Python SDK 客户端 / 服务端与 MCP Inspector CLI 联调，未对其他厂商的远程 MCP 服务验证。
- **标签预算不是访问控制**：标签由调用方自行填写，不带标签即可绕开该标签的预算；要限制某个调用方请使用密钥 / 团队 / 组织预算。
- **预算窗口边界**：窗口重置时刻之前已发出、之后才落库的请求费用会计入新窗口（落库延迟通常为数百毫秒）；多副本下各副本的窗口计数经数据库同步，延迟与其他预算相同。
- **与 LiteLLM 的有意差异**：上游不可达时返回 502（LiteLLM 为 500；502 更准确，OpenAI / Anthropic SDK 对两者同样重试）；权重为 0 的部署在**所有**路由策略下都只作备份（LiteLLM 仅在 simple-shuffle 下如此）；部署级 TPM / RPM 上限在所有路由策略下都强制执行；删除用户会同时删除其名下密钥（保留墓碑记录），仍有团队的组织不能删除。
- **与 LiteLLM 相比未实现**：LiteLLM 控制台的用户名密码登录与其会话令牌（`/v2/login`、`litellm_login_` 令牌）、JWT 到密钥的映射表（`/jwt/key/mapping`）、工具 / 工作流清单（`/v1/tool/list`、`/v1/workflows`）、GDPR 合规检查接口（`/compliance/gdpr`）、Gemini 原生直通入口（`/gemini/v1beta/…:generateContent`）、回调日志回放（`/v1/rust_control_plane/logs`）、`/spend/capture_rate` 对 Bedrock / Azure / Vertex 账单接口的读取（仅 OpenAI，其余厂商手工填入账单金额）、团队级的 `router_settings`（密钥级仅标签路由开关生效）、自动路由中的 adaptive / quality / switchyard 路由与 `/auto_router/*` 管理接口、项目级 `budget_id` / `model_max_budget` / `object_permission` / `guardrails`、凭据库中 api_key / api_base / api_version 之外的字段（AWS、Vertex 等凭据）、经 Redis 跨副本共享的熔断状态、Redis 中的消费计数器、LiteLLM 的护栏注册表（stllm 的护栏在配置文件中定义）。逐项对照见 [`conformance/README.md`](conformance/README.md)。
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
internal/mcp         MCP 协议客户端、上游会话与健康状态（internal/mcp/mcptest：模拟 MCP 服务器）
```
