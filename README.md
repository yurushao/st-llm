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

**密钥、预算与限流**
- 虚拟密钥：别名、可用模型、过期时间、IP 白名单、角色（user / viewer / admin）、禁用、轮换、清零已用额度；删除团队时其密钥在同一事务内一并删除（保留墓碑记录），指向不存在团队的密钥在鉴权时一律拒绝
- 预算按 密钥 / 团队 / 团队成员 / 用户 / 客户 多层同时生效，支持按日 / 周 / 月自动重置（按配置时区对齐自然日、自然月）。用户个人预算默认只覆盖其个人密钥，团队密钥由团队预算与成员预算约束（`general.user_budget_applies_to_team_keys` 可改为全部覆盖）
- 多窗口预算（`budget_limits`）：同一对象可同时设置多个周期上限（例如"每日 ¥100 且每月 ¥2000"），适用于密钥、团队、用户、团队成员、客户、组织；各窗口独立计数、独立按配置时区对齐重置，计数与调用日志在同一事务内写入（重放不重复计费）
- 软预算（`soft_budget`，密钥 / 团队 / 用户 / 预算对象 / 组织 / 标签 / 访问组）：越过即告警（每个预算周期一次），**不拦截**请求；`/key/info`、`/team/info` 返回 `soft_budget_exceeded`
- 可复用预算对象（`/budget/*`）可关联到密钥与团队成员（`budget_id`）：提供其自身未设置的上限、软预算、周期与限流；仍被引用的预算对象不能删除
- 组织层级（`/organization/*`）：组织 → 团队 → 密钥。组织的预算（含多窗口）、可用模型、禁用状态与 RPM / TPM 对其下所有团队生效；团队的模型、预算、限流不能超出所属组织；组织管理员是介于全局管理员与团队管理员之间的第三级委托权限（可在本组织内建 / 删团队，并自动成为其下各团队的管理员，不能修改组织本身）
- 标签预算（`/tag/new` 等）：为请求标签声明说明与共享预算，凡携带该标签的请求共同消耗；模型访问组共享预算（`PUT /access_group/{名称}/budget`）：通过该访问组访问模型的所有密钥共用一个额度
- 按模型预算回退（密钥 `budget_fallbacks`）：某模型的密钥预算（`model_max_budget`）用尽后改用指定的回退模型（回退模型同样受该密钥的模型权限与预算约束）
- 客户（请求的 `user` 字段）首次产生消费时自动建档，带总量与单密钥速率上限；客户的 `default_model`：当客户受区域限制且所请求模型在该区域没有部署时，改由该默认模型服务（仍受调用密钥的模型权限约束）
- RPM / TPM / 并发限流（滑动窗口），内存或 Redis 后端（多副本共享）；可为模型组设置“每个密钥”的默认限额（`default_api_key_rpm_limit`）；429 响应说明触发的限额类型与范围

**计费与可观测**
- 人民币计价（美元价格按配置汇率折算），支持缓存命中价、按次、按图计费；上游不返回用量时估算
- 调用日志（可按网关请求 ID 或客户端看到的响应 ID `chatcmpl-…` / `msg_…` / `resp_…` 查询，可按标签、客户过滤）、汇总报表、审计日志（`/audit/logs`，另提供 LiteLLM 形态的 `/audit`）；Prometheus 指标 `/metrics`
- 可选的按密钥指标（`logging.metrics_per_key: true`，默认关闭）：在 `stllm_*` 之外额外导出 LiteLLM 同名指标（`litellm_spend_metric_total`、`litellm_requests_metric_total`、`litellm_total_tokens_metric_total`、剩余预算 gauge 等），便于沿用现有 LiteLLM Grafana 看板；序列数有上限（`metrics_max_series`，超出部分并入 `other`）
- 用量报表：按标签（`/spend/tags`）、按日活动（`/user|team|tag|customer/daily/activity`）、消费报告（`/global/spend/report`）、费用试算（`/spend/calculate`）。报表读取与调用日志同事务维护的每日汇总表，不扫描日志表
- 告警推送：飞书、钉钉、企业微信、通用 Webhook（预算阈值、部署熔断、请求失败、护栏拦截）
- 日志回调：JSONL 文件（供 Filebeat / SLS / ELK 采集）、Webhook、Langfuse（旧版 ingestion 接口）

**内容安全**
- PII：手机号、身份证（校验位）、银行卡（Luhn）、邮箱、IPv4、护照、统一社会信用代码、车牌、各类密钥；可脱敏、拦截或仅记录
- 敏感词：Aho-Corasick 自动机，支持十万级词库与全半角、零宽字符、分隔符干扰归一化
- 自定义正则、外部内容安全 Webhook；输入与输出两个阶段；可按密钥启用

**缓存**
- 响应缓存（内存 LRU 或 Redis），默认按密钥隔离，流式请求可由缓存回放，请求级 `cache: {"no-cache": true}`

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

多副本下的行为边界：限流与缓存经 Redis 共享；预算在每个副本内实时生效、跨副本经数据库同步（延迟约为 `auth_cache_ttl` + 记账刷新间隔，默认数秒）；熔断状态为各副本独立。

## 安全设计

- 虚拟密钥只存带密钥的哈希（HMAC），明文仅在创建时返回一次；厂商密钥在数据库中以 AES-256-GCM 或 SM4-GCM 加密
- 管理面：IP 白名单、认证失败节流、角色分离（admin 密钥不能创建 admin）、全量审计日志
- 数据面：同一来源地址短时间内出示大量无效凭证（无效密钥 / 无效 JWT）后短暂返回 429，内存有界，阈值可配（`server.auth_fail_limit`）
- 管理 API 添加模型时校验 `api_base`（拒绝云元数据与链路本地地址），并在每次出站拨号时复核实际地址（防 SSRF 与 DNS 重绑定）；模型配置中的环境变量引用仅主密钥可用，且不可引用网关自身密钥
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

本轮压测的密钥带两个预算窗口（每小时、每月），所属团队带一个每日窗口，团队归属于一个带预算的组织，即多窗口预算与组织校验都在请求路径上。两轮共 648,370 个请求（各 10 秒），磁盘缓冲回放完毕后入库日志条数与压测端计数一致，密钥累计消费、团队消费、日志费用合计、每日汇总表合计、三个预算窗口计数与组织预算计数八者一致。基线一行为早先测得，本轮未重测；同一时段在同一台（当时有其他负载的）机器上对比上一版本与本版本（不带窗口的普通密钥）：上一版本 3.97 万 / 1.93 万 RPS，本版本 4.04 万 / 1.96 万 RPS，未见退化。模拟上游即时返回，这组数字反映的是网关自身开销，不代表接真实模型时的端到端延迟；生产容量请在目标硬件上用 `cmd/stllm-bench` 复测。

入口速率超过数据库写入速率时，调用记录先写入本地磁盘缓冲（`data/spool`），之后自动回放，按请求 ID 去重，不丢不重；期间报表有延迟，预算拦截不受影响。

## 已知限制

- **数据库验证范围**：存储层测试套件（含从上一版本表结构升级的测试）在 SQLite、PostgreSQL 14 与 MySQL 8.4 的真实实例上通过；另用上一版本的二进制建库写入数据、再由本版本接管的方式在三种数据库上验证了升级。其他版本（如 MySQL 5.7、MariaDB、PostgreSQL 12 及更早）未验证。
- **未对真实厂商 API 做联调**：协议转换、错误分类基于各家公开文档与模拟上游测试；厂商预置地址中零一万物未能验证连通。
- **告警与回调未对真实服务验证**：飞书、钉钉、企业微信按官方文档实现并用本地 mock 校验签名；Langfuse 使用其旧版 ingestion 接口，新版可能已停用。
- **Token 估算**：上游不返回用量时按字符估算（非分词器），`/v1/messages/count_tokens` 同为估算值。
- **流式输出护栏只能拦截不能脱敏**；流式中超过约 1 KiB 的敏感片段可能漏检。
- **熔断状态、管理面登录节流为各副本独立**；限流在 Redis 故障时默认退化为各副本本地限流。
- **钉钉 / 飞书 / 企业微信登录未对真实服务验证**：三种控制台登录依据各厂商官方文档实现，目前只在本地模拟服务（fake server）上通过测试，尚未在真实的钉钉 / 飞书 / 企业微信环境中验证，上线前请在测试企业中完整走通登录、权限白名单和部门映射。已知限制：飞书使用文档标注为"历史版本"的 `authen/v2/oauth/token` 与 `tenant_access_token/internal` 接口（新版 v3 接口未实现）；钉钉通讯录查询使用旧版 `oapi.dingtalk.com`（`gettoken`、`topapi`）接口；企业微信不获取手机号 / 邮箱等敏感信息（需成员 OAuth2 手动授权，未实现）；部门白名单与团队映射只匹配成员的直属部门，不展开上级部门；登录 state 的"一次性"在单个网关进程内保证，多副本部署时依赖厂商授权码的一次性。
- **标签预算不是访问控制**：标签由调用方自行填写，不带标签即可绕开该标签的预算；要限制某个调用方请使用密钥 / 团队 / 组织预算。
- **预算窗口边界**：窗口重置时刻之前已发出、之后才落库的请求费用会计入新窗口（落库延迟通常为数百毫秒）；多副本下各副本的窗口计数经数据库同步，延迟与其他预算相同。
- **与 LiteLLM 的有意差异**：上游不可达时返回 502（LiteLLM 为 500；502 更准确，OpenAI / Anthropic SDK 对两者同样重试）；权重为 0 的部署在**所有**路由策略下都只作备份（LiteLLM 仅在 simple-shuffle 下如此）；部署级 TPM / RPM 上限在所有路由策略下都强制执行；删除用户会同时删除其名下密钥（保留墓碑记录），仍有团队的组织不能删除。
- **与 LiteLLM 相比未实现**：项目层级（团队之下的 `/project/*`）、自动 / 复杂度路由（auto_router）、MCP 网关与 MCP 服务器注册、会话视图（`/spend/logs/session/ui`，网关不记录会话 ID）、请求排队接口（`/queue/*`）、健康探测写入消费日志、LiteLLM 控制台的用户名密码登录与其会话令牌（`/v2/login`）、运行时管理回退链与路由参数（`/fallback`、`/config/update`、`/router/settings`；stllm 以配置文件 + 热重载管理）、JWT 到密钥的映射表（`/jwt/key/mapping`）、凭据库（`/credentials`）、工具 / 工作流清单（`/v1/tool/list`、`/v1/workflows`）、GDPR 合规检查接口、对接 OpenAI 账单的 `/spend/capture_rate`、密钥 / 团队级的 `router_settings`（仅支持请求级 `router_settings_override`）、LiteLLM 的护栏注册表（stllm 的护栏在配置文件中定义）。逐项对照见 [`conformance/README.md`](conformance/README.md)。
- **限流窗口**：采用滑动窗口计数（上一分钟按比例折算），不是“自首次请求起 60 秒”的固定窗口；对极小的限额（如 RPM 1），被拒绝后最长约 120 秒才恢复。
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
```
