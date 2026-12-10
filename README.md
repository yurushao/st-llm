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
- 重试（指数退避 + 抖动）、按部署熔断冷却、部署级 RPM / TPM / 并发上限
- 回退链：通用回退、上下文超长回退、内容策略回退、默认回退、请求级 `fallbacks`
- 模型别名与通配路由（`siliconflow/*`）；超时与流式空闲超时；可选后台探活
- 流式响应在首字节前失败同样会重试与回退

**密钥、预算与限流**
- 虚拟密钥：别名、可用模型、过期时间、IP 白名单、角色（user / viewer / admin）、禁用、轮换、清零已用额度；团队删除后其密钥立即失效
- 团队与用户两级归属，预算按 密钥 / 团队 / 用户 三层同时生效，支持按日 / 周 / 月自动重置（按配置时区对齐自然日、自然月）
- RPM / TPM / 并发限流（滑动窗口），内存或 Redis 后端（多副本共享）

**计费与可观测**
- 人民币计价（美元价格按配置汇率折算），支持缓存命中价、按次、按图计费；上游不返回用量时估算
- 调用日志、汇总报表、审计日志；Prometheus 指标 `/metrics`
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
| 经网关，非流式 | 约 4.5 万 RPS | 3.2 ms | 23 ms | 0 |
| 经网关，流式 | 约 2.3 万 RPS | 6.9 ms | 34 ms | 0 |

两轮共 679,121 个请求，入库日志条数与压测端计数一致，密钥累计消费与日志费用合计一致。模拟上游即时返回，这组数字反映的是网关自身开销，不代表接真实模型时的端到端延迟；生产容量请在目标硬件上用 `cmd/stllm-bench` 复测。

入口速率超过数据库写入速率时，调用记录先写入本地磁盘缓冲（`data/spool`），之后自动回放，按请求 ID 去重，不丢不重；期间报表有延迟，预算拦截不受影响。

## 已知限制

- **MySQL 未在真实实例上验证**：代码路径经 SQLite / PostgreSQL 强制走 MySQL 分支测试过，但没有执行过真实 MySQL。PostgreSQL 在 14 上验证。
- **未对真实厂商 API 做联调**：协议转换、错误分类基于各家公开文档与模拟上游测试；厂商预置地址中零一万物未能验证连通。
- **告警与回调未对真实服务验证**：飞书、钉钉、企业微信按官方文档实现并用本地 mock 校验签名；Langfuse 使用其旧版 ingestion 接口，新版可能已停用。
- **Token 估算**：上游不返回用量时按字符估算（非分词器），`/v1/messages/count_tokens` 同为估算值。
- **流式输出护栏只能拦截不能脱敏**；流式中超过约 1 KiB 的敏感片段可能漏检。
- **熔断状态、管理面登录节流为各副本独立**；限流在 Redis 故障时默认退化为各副本本地限流。
- **与 LiteLLM 相比未实现**：团队成员与团队管理员委派、组织 / 项目层级、JWT / OIDC 单点登录、模型访问组、标签与终端用户预算、`/v1/responses`、批处理与文件接口、MCP 网关、按响应 ID 查询调用日志。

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
