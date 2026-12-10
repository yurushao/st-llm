# LiteLLM conformance run

Runs LiteLLM's own black-box proxy tests against `stllm` to measure how far it behaves like the LiteLLM proxy.
The harness only *references* a LiteLLM checkout (`LITELLM_SRC`); no LiteLLM file is copied into this repository.

Results in this document were produced against LiteLLM commit `7c04b09b` (2026-12-09 PST / 2026-12-10 UTC).

## Run it

```bash
LITELLM_SRC=/path/to/litellm conformance/run.sh            # everything in selected.txt minus deselected.txt
CONF_ONLY="management other" conformance/run.sh            # a subset of paths
conformance/run.sh -- -k regenerate --tb=short             # extra pytest arguments after --
CONF_REDIS=1 conformance/run.sh                            # rate limiter and response cache on a throwaway Redis
```

`run.sh`

1. refuses to start if port 4000 (gateway) or 4010 (mock upstream) is taken — it never kills a foreign process;
2. builds `bin/stllm` and `bin/mockllm`;
3. creates `conformance/.venv` (git-ignored, never the system Python) and installs `requirements.txt`;
4. starts the mock upstream and the gateway with `config.yaml` on a fresh SQLite database in a temp dir, waits for
   `/health/readiness`, and stops both on exit;
5. runs pytest from `$LITELLM_SRC/tests/e2e` and writes `results/junit.xml`, `results/summary.md` and the
   gateway/mock logs.

Environment knobs: `LITELLM_SRC`, `CONF_ONLY`, `CONF_PORT` / `CONF_MOCK_PORT`, `CONF_RESULTS`, `CONF_TEST_TIMEOUT`
(per-test seconds, default 180), `CONF_KEEP_TMP=1`, `E2E_POLL_TIMEOUT` (default 30 s; upstream default is 120 s).

`CONF_REDIS=1` additionally starts a throwaway `redis-server` (found in `CONF_REDIS_SERVER`, `PATH` or
`/opt/homebrew/bin`) on a free port (or `CONF_REDIS_PORT`) bound to 127.0.0.1, without persistence, inside the run's
temp dir; patches the run's copy of the config (`general.redis_url`, `rate_limit.backend: redis`,
`cache.backend: redis`); exports `REDIS_HOST` / `REDIS_PORT` to the tests; and stops that Redis (only the process it
started) on exit or interrupt. In this mode the `out-of-scope:needs-redis` lines of `deselected.txt` are run and the
lines of `deselected-redis.txt` are deselected instead. `CONF_RATE_LIMIT_ALGORITHM=sliding|fixed` writes
`rate_limit.algorithm` into the config copy. The summary names the mode and, in Redis mode, the Redis commands the
gateway issued.

The exit code is pytest's: non-zero while any selected case fails.

## What is being run

LiteLLM's test tree at this commit, and what applies to a Go reimplementation:

| Suite | Size | Applicable? |
|---|---|---|
| `tests/unit` | 3,055 files, ~85k test functions | No. Imports `litellm` Python internals. |
| `tests/integration` | 1,320 files, 9,647 test functions | Not as-is. It drives a proxy over HTTP, but its fixtures also assert through direct SQL on LiteLLM's Prisma tables (`LiteLLM_VerificationToken`, …), import the `litellm` package (which needs its native Rust extension) and, for 581 files, boot their own LiteLLM process. See "Not attempted" below. |
| `tests/e2e` | 1,368 cases collected (134 of them behind upstream opt-in markers) + 3 modules that import `litellm` | **Yes.** Pure HTTP against `LITELLM_PROXY_URL` with `LITELLM_MASTER_KEY`. This is the conformance suite. |
| `tests/e2e_harness`, `tests/harness_e2e`, `tests/benchmarks`, `tests/code_coverage_tests`, `tests/documentation_tests`, Rust harnesses, … | — | No. They test LiteLLM's test harness, SDK, docs or repository hygiene. |

`tests/e2e` is written for real providers. Here every deployment points at `bin/mockllm`: the config prewires the
model names the suite expects, and the gateway process gets `OPENAI_API_BASE`, `ANTHROPIC_API_BASE` … pointing at
the mock, so models the tests register themselves (`openai/gpt-5.5` with `api_key: os.environ/OPENAI_API_KEY`) land
there too. Nothing leaves the machine.

### Selected suites (`selected.txt`)

| `tests/e2e` suite | Collected | Why selected |
|---|---:|---|
| `access_control` | 23 | key/team model allow-lists, route permissions, error shapes |
| `management` | 133 | key / team / user / model management API |
| `other` | 30 | health probes, master-key auth |
| `quota_management` | 133 | rate limits, budgets, spend tracking and reporting |
| `router` | 37 | fallbacks, retries, cooldowns, routing strategies |
| `batches` (3 of 46 cases) | 3 | the three `/v1/files` cases that do not depend on the suite's session fixture (see below) |

Inside those suites, individual cases are removed through `deselected.txt`, one node id per line with a category and
a reason:

- `out-of-scope:*` — LiteLLM-specific features stllm intentionally does not have, or cases that need
  infrastructure the run does not have:
  - `jwt-sso`: stllm implements JWT/OIDC, but these cases drive a Keycloak realm;
  - `litellm-ui`: LiteLLM's dashboard username/password login (`/v2/login`) and its `litellm_login_` session tokens
    (the cases mint such a token themselves under LiteLLM's key derivation); the stllm console has its own login
    and session format;
  - `litellm-admin-misc`: LiteLLM's tool catalog (`/v1/tool/list`), workflow runs (`/v1/workflows/runs`), GDPR
    verdict endpoint (`/compliance/gdpr`), the JWT-claim-to-key mapping table (`/jwt/key/mapping/*`; not built
    because a mapping the JWT authenticator does not honour would be a fake), and the two MCP server *submission*
    cases (`/v1/mcp/server/register` + approval workflow);
  - `needs-redis` (2): run only with `CONF_REDIS=1`;
  - `multi-replica-cooldown` (1): expects two proxy replicas behind one front door sharing cooldown state through
    Redis within a second; stllm keeps cooldown state per replica and the harness runs one gateway (the case's
    first assertion also expects LiteLLM's 500 for an unreachable upstream);
- `gap:*` — LiteLLM capabilities stllm lacks today. What is left: the three key-attribution cases, whose module
  fixture drives every spend write path of one key. `/queue/chat/completions` is implemented, but the fixture also
  calls the Gemini-native pass-through (`/gemini/v1beta/models/{model}:generateContent`) and LiteLLM's callback-log
  replay (`/v1/rust_control_plane/logs`), which stllm does not have;
- `needs-real-provider` — cannot be satisfied by a mock (provider-specific billing, Bedrock, Azure content filter…);
- `litellm-internal:*` — asserts a LiteLLM implementation detail stllm deliberately does not imitate:
  - `cost-map` (7): the case prices a model from LiteLLM's bundled cost map; stllm prices come from its own
    configuration. This keeps out the four access-group pooled-budget cases and the auto-router alias-pricing case,
    whose models are registered without prices;
  - `router-semantics` (2): the case needs weight 0 to be an ordinary candidate outside simple-shuffle and a
    deployment `tpm` not to be enforced under simple-shuffle; stllm treats weight 0 as backup-only and enforces
    deployment limits under every strategy;
  - `log-model-format` (1): the semantic auto-router case passes its routing assertions, but requires the embedding
    spend row's `model` to read `openai/text-embedding-3-small`; stllm rows carry the upstream model id without the
    provider prefix. A view that added the prefix for this one kind of row was written and removed again: it would
    have existed only to satisfy the case;
  - `redis-spend-counter` (1, Redis mode only, `deselected-redis.txt`): reads LiteLLM's own Redis key
    `spend:key:{sha256(key)}`; stllm keeps no spend counter in Redis. Without Redis the case skips itself.
  The features themselves — pooled access-group budgets, `/cost/estimate`, the per-request `routing_strategy`
  override, the auto-router — are implemented and covered by stllm's own Go end-to-end tests.

Everything not listed runs, and a failure there is a conformance failure.

### Suites not selected

Each of these was tried against the mock stack on 2026-12-10 before being left out:

| `tests/e2e` suite | Collected | Outcome of the trial run / reason |
|---|---:|---|
| `batches` (other 43 cases) | 43 | The suite's session fixture registers Azure, Vertex AI and Bedrock batch deployments through `/model/new`; stllm has no Vertex AI / Bedrock provider, so the fixture fails and every dependent case errors on setup (35 errors, 2 failures, 6 upstream skips in the trial). The 3 fixture-independent cases pass and are selected. |
| `guardrails` | 31 | 30 failed, 1 upstream skip: the cases configure LiteLLM's guardrail registry (`/guardrails`, Presidio, Bedrock guardrails, OpenAI moderation); stllm's guardrails are configured in its own config file. |
| `logging` | 28 + 1 module importing `litellm` | 0 passed: delivery to Datadog, S3, GCS, OTEL collectors and Langfuse cloud, and LiteLLM's Prometheus metric names. |
| `llm_translation`, `claude_code`, `codex` | 756 | Trial run stopped after 9 minutes at about half of the cases, the large majority failing: real-provider wire behaviour (OpenAI / Anthropic / Bedrock / Vertex / Azure accounts) and the real Claude Code / Codex CLIs. Not counted, not claimed. |
| `mcp`, `a2a` | 17 | `mcp`: stllm has an MCP gateway, but every case of this suite registers the real Datadog remote MCP server (`https://mcp.<DD_SITE>/v1/mcp`, needs `DD_API_KEY` / `DD_APP_KEY`) and the guardrail case also needs LiteLLM's `/guardrails` registry, so none can run here. The same behaviours (key / access-group / toolset scoping, 403 `access_denied` on `/mcp-rest/tools/call`, 400 on a blocked argument) are covered by stllm's own tests against a fake MCP server. `a2a`: agent-to-agent protocol, not implemented. The MCP registry cases of the `management` suite (`test_mcp_lifecycle_e2e.py`, 10 cases) are selected: 9 pass, 1 is skipped upstream. |
| `migrations`, `perf`, `ui` | — | Prisma migrations in Docker, load tests, Playwright against LiteLLM's dashboard |

### Not attempted: `tests/integration`

Roughly 330 of its files (grep estimate) only use the `gateway` / `scenario` fixtures and would be meaningful for stllm
(model access allow-lists, key limits, error relay, streaming pass-through, embeddings wire format …). They cannot
run unmodified: every `scenario` cleanup asserts on LiteLLM's PostgreSQL tables, and the support package imports
`litellm`. Running them needs an adapter (a pytest plugin in this directory that replaces the SQL read-back with
management-API calls) — not done yet, and nothing about that suite is claimed here.

## Environment differences that matter when reading results

- **Master key.** stllm rejects master keys shorter than 16 characters, so LiteLLM's customary `sk-1234` cannot be
  used; the run uses `sk-1234-stllm-conformance` (the e2e suite reads the key from `LITELLM_MASTER_KEY`).
- **Database.** SQLite in a temp directory. No Redis in the default mode (cases that need it are deselected); `CONF_REDIS=1` runs the limiter and the cache on a throwaway Redis.
- **Currency.** stllm accounts in CNY; the run sets `usd_to_cny: 1` so LiteLLM's USD arithmetic can be compared.
- **Timezone.** `server.timezone: UTC`, so the calendar days of the daily reports match the dates the tests compute.
- **Upstream.** `mockllm` answers every model with an echo and deterministic usage. Tests that depend on a real
  provider's behaviour (context-window refusals, content filters, prompt-cache accounting, provider price maps)
  are deselected as `needs-real-provider`.
- **Timeout status.** stllm answers an upstream timeout with 504 by default; LiteLLM with 408. `config.yaml` sets
  the compatibility switch `router.timeout_status: 408`, so `test_request_timeout_exceeds_deadline` passes *with the
  switch on*. With stllm's default it fails on the status code only.
- **Prewired models.** Besides the models `tests/e2e` documents, `config.yaml` declares `openai-responses-codex`
  (for the `/v1/responses` cases) and `e2e-alias-rl-target` with `default_api_key_rpm_limit: 3` plus the alias
  `e2e-alias-rl-alias` (the configuration `test_model_group_alias_rate_limit_e2e.py` asks the proxy to have), and
  `e2e-config-fallback-primary` with a `router.fallbacks` rule in the file: `TestFallbackManagement` requires
  `router_settings.fallbacks` to be owned by the proxy's config file so that a runtime write to it is refused.
- **Per-key Prometheus series.** stllm exports LiteLLM-compatible per-key metric families only when
  `logging.metrics_per_key` is on (default off: one series per virtual key is unbounded cardinality unless capped).
  `config.yaml` turns the opt-in on, so `test_one_request_lands_the_same_spend_on_every_surface`, which reads
  `litellm_spend_metric_total{hashed_api_key=…}` from `/metrics/`, passes *with the switch on*. With stllm's
  default the case fails at that last read (the spend-log, key, team and usage-export surfaces still agree).
- **Reruns.** The upstream `pytest.ini` reruns network/5xx failures once; this harness passes `--reruns 0`.
- **Poll timeout.** `E2E_POLL_TIMEOUT` is 30 s here (upstream default 120 s). One case cannot pass with 30 s on any
  proxy (`test_rpm_limit_resets_after_window` waits for a 60 s window); see the failures below.
- **Run time.** The multi-window budget cases wait for real 30 s windows to elapse; a full run takes about 13 minutes.

## Result of the last runs (2026-12-10, LiteLLM commit `7c04b09b`)

All numbers in this section come from two full runs of `conformance/run.sh` on the final tree (including the MCP
gateway): the default mode, finished 05:39 PST / 13:39 UTC, and `CONF_REDIS=1`, finished 05:53 PST / 13:53 UTC
(redis-server 8.4.0).

| | default | `CONF_REDIS=1` |
|---|---:|---:|
| collected in the selection | 363 | 363 |
| deselected (as pytest counts them; a line without a parameter id covers every parameter) | 91 | 90 |
| ran | 272 | 273 |
| **passed** | **262** | **264** |
| failed | 2 | 2 |
| skipped (upstream's own `pytest.skip`) | 8 | 7 |

Default mode by suite:

| suite | passed | failed | skipped | run |
|---|---:|---:|---:|---:|
| access_control | 23 | 0 | 0 | 23 |
| batches (3 selected cases) | 3 | 0 | 0 | 3 |
| management | 104 | 0 | 1 | 105 |
| other | 6 | 0 | 0 | 6 |
| quota_management/budgets | 38 | 0 | 2 | 40 |
| quota_management/ratelimit | 6 | 1 | 1 | 8 |
| quota_management/spend_tracking | 59 | 0 | 1 | 60 |
| router | 23 | 1 | 3 | 27 |
| **total** | **262** | **2** | **8** | **272** |

Redis mode differs in two suites: quota_management/budgets 38 / 0 / 1 (39 run: the cold-counter case is deselected
instead of skipping itself) and quota_management/ratelimit 8 / 1 / 1 (10 run: the two Redis cases run and pass). The
gateway issued `EVALSHA 126, EVAL 2, GET 4, SET 6` against Redis during that run; no failure is specific to the
Redis backends.

Deselected lines by class (default mode; 87 lines): `out-of-scope:*` 53 (jwt-sso 39, litellm-admin-misc 6,
litellm-ui 5, needs-redis 2, multi-replica-cooldown 1), `gap:*` 3 (spend-reporting-extended 3),
`needs-real-provider` 21, `litellm-internal:*` 10 (cost-map 7, router-semantics 2, log-model-format 1).
Redis mode: needs-redis 0, plus `litellm-internal:redis-spend-counter` 1 (86 lines).

The skips are upstream's own: `test_created_server_is_listed_with_every_field` (upstream marks a product gap),
`test_end_user_model_max_budget_enforces_per_model_rpm` (product gap),
`test_cold_counter_reseed_keeps_counter_equal_to_db_spend` (needs Redis; default mode only),
`test_strict_mode_blocks_saturated_priority_but_serves_the_other` (LIT-5118),
`test_terminal_batch_cost_row_joins_the_retrieving_key` (no cost row for a $0 batch),
`test_llm_classifier_runs_and_routes_by_semantic_tier` (LIT-4521; no longer deselected, it skips itself), and the
two per-request routing-strategy cases upstream disabled (LIT-7682).

### The 2 failures (same in both modes)

| Case | Cause | Status |
|---|---|---|
| `ratelimit/test_rate_limit_e2e::test_rpm_limit_resets_after_window` | The case waits for a key with `rpm_limit: 1` to recover and requires that to take at least 55 s, but polls for `E2E_POLL_TIMEOUT`, which this harness sets to 30 s: it cannot pass here on any proxy. Run on its own with `E2E_POLL_TIMEOUT=120` it passes: deterministically in 60 s with `rate_limit.algorithm: fixed` (LiteLLM's semantics, now available as an option; verified on the memory and the Redis backend), and usually but not always with the default sliding window (recovery between 60 s and 120 s after the request, depending on where in the clock minute it landed; 89 s in the control run). The harness timeout and the default algorithm were left as they are, so the case keeps failing in the full run. | Harness limit; the semantic difference is now a configuration choice. |
| `router/test_reliability_cooldowns_e2e::test_5xx_trips_cooldown_then_recovers` | The case builds its "always 500" deployment by pointing a deployment at this same proxy fronting an unreachable address. LiteLLM answers an unreachable upstream with 500 (`APIConnectionError.status_code`); stllm answers 502 Bad Gateway, so the first assertion fails before the cooldown behaviour is looked at. A switch like `router.timeout_status` was considered and not added: this test is the only reason found (the OpenAI and Anthropic SDKs retry every status >= 500 in the same branch), and 502 tells an operator the fault is upstream of the gateway. The same cooldown / zero-weight-backup behaviour is exercised by the 429, 401 and timeout variants, which pass. | Deliberate difference, documented in the README's known limitations. |

### What changed since the previous run

The previous documented run had 238 cases running with 230 passed and 2 failed. What moved into the passing set (+32):
projects (5: `/project/*`, project model lists incl. `all-team-models`, block, key attach / detach), the auto-router
(11 of 14: tag split between a strategy marker and a plain deployment on chat, messages and responses, tag
consumption, strict tag denial, heuristic scope, alias credentials; of the other three, one now skips itself
upstream and two are deselected as `litellm-internal`), runtime fallback management (2) and router settings through
`/config/update` (1), the credential encryption check (1), `/spend/capture_rate` (1), health probes written as spend
rows under `litellm-internal-health-check` (1), the session view route (1), and — from the MCP gateway work, which
is documented separately — the MCP server / toolset lifecycle cases (9 passing, 1 upstream skip). With `CONF_REDIS=1`
the two Redis-backed rate-limit cases pass as well.

## Case-level triage of the six remaining suites (2026-12-10, 06:13–06:49 PST / 14:13–14:49 UTC)

The numbers above this section are from the earlier full runs and are **not** updated here; the selection changed
after them (see "Effect on the selection"). This section records a case-by-case reading of `guardrails`, `logging`,
`claude_code`, `codex`, `llm_translation` and `mcp` (824 collected cases) and a trial run of the runnable ones on
private ports against the mock stack. The tree was moving while it ran (other work landed `/guardrails`, provider
pass-through routes and Bedrock / Vertex registration during the session), so pass / fail is a snapshot.

"Runnable on mock" means: pure HTTP against the proxy where an echo upstream with deterministic usage can satisfy
the assertions. A case that would pass only because a route is missing or a check is absent is not counted as
runnable evidence.

| Suite | Collected | Needs a real provider | Needs a CLI / external service | LiteLLM-only admin surface | Upstream skip / opt-in | `litellm-internal:cost-map` | Runnable on mock | Passed | Failed |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `guardrails` | 31 | 9 (OpenAI moderation 5, Gemini 3, Vertex 1) | 7 (Bedrock ApplyGuardrail) | 4 (`/policies` 2, `custom_code` 2) | 1 | 0 | 10 | 2 | 8 |
| `logging` | 28 | 0 | 26 (OTEL collector + Jaeger 11, Datadog 8, Langfuse 3, S3 3, GCS 1) | 0 | 0 | 0 | 2 | 1 | 1 |
| `claude_code` | 97 | 9 (Bedrock 5, Azure AI 2, Vertex 2) | 72 (the `claude` CLI) | 0 | 14 | 0 | 2 | 2 | 0 |
| `codex` | 119 | 6 | 96 (`codex exec`) | 0 | 17 | 0 | 0 | – | – |
| `llm_translation` | 540 | 417 | 8 (litellm SDK in-process 4, Zapier MCP token 3, live vLLM 1) | 0 | 22 | 18 | 75 (74 selected) | 60 | 13 (+1 errored in its own fixture's teardown) |
| `mcp` | 9 | 0 | 9 (every case registers the real Datadog MCP server: `DD_API_KEY` / `DD_APP_KEY`) | 0 | 0 | 0 | 0 | – | – |
| **total** | **824** | | | | | | **89 (88 selected)** | **65** | **22 (+1 error)** |

`llm_translation` real-provider cases by primary provider: OpenAI 120, Bedrock 61, Azure OpenAI 55, Anthropic 35,
Bedrock Mantle 31, Ollama 26, Vertex 22, Gemini 17, Mistral 15, Together 14, Azure AI 12, Cohere 5, DeepSeek 3,
Polly 1. Not collected at all: 11 opt-in `logging` cases, 31 opt-in `llm_translation` cases, and three modules that
fail to import (`import litellm`, `reportlab`).

### The failures of the runnable cases, by owner

None is in the MCP gateway, SSO or the console-facing admin API. The fixes below are for the owners of those areas;
nothing in their packages was changed for this triage.

Observability / guardrails (10):

| Case | What stllm does | What the case needs |
|---|---|---|
| `guardrails/test_block_code_execution_guardrail_e2e` (1) | `POST /guardrails` with `guardrail: block_code_execution` → 400 (type not implemented) | the guardrail type; a blocked reply containing "content blocked" with `completion_tokens` 0 |
| `guardrails/test_tool_permission_guardrail_e2e` (3) | same 400 for `guardrail: tool_permission` | `rules`, `default_action`, `on_disallowed_action=block`; 400 naming the denied tool and "guardrail" (chat), "Violated guardrail policy" (messages / responses) |
| `guardrails/test_guardrail_information_response_e2e` (1) | 200 without `guardrail_information` when `include_guardrail_response: true` | one entry `{guardrail_name, guardrail_status: "success", duration}` |
| `guardrails/test_team_disable_global_guardrail_e2e` (2) | blocks with a Chinese-only message; ignores team `metadata.disable_global_guardrails` | message containing "content blocked" or the matched keyword; honour the team flag for `default_on` guardrails |
| `guardrails/test_key_guardrail_image_edit_e2e` (1) | key `metadata.guardrails` stored but not enforced | enforce key-attached guardrails (the case then also needs `POST /v1/images/edits`) |
| `logging/test_prometheus_queue_time_e2e` (1) | no `litellm_request_queue_time_seconds` in `/metrics` | that histogram with an `api_key_alias` label |
| `llm_translation/test_custom_pricing_e2e[gemini]` (1) | spend correct (0.0033), row has no `metadata.cost_breakdown` | `metadata.cost_breakdown.{input_cost, output_cost}` on the `/spend/logs` row |

Provider adapters / pass-through (12):

| Case | What stllm does | What the case needs |
|---|---|---|
| `llm_translation/test_audio_transcriptions_e2e::test_missing_model_returns_error` (1) | 400 "缺少必填参数 model" | body containing "model=none", "invalid model" or "model is required" |
| `llm_translation/test_embedding_only_supported_endpoints_e2e` (1) | `model_info.supported_endpoints` stored, not enforced | 400 "… is not supported by model=<name>. Supported endpoints: /v1/embeddings" |
| `llm_translation/test_google_native_e2e` (1) | `POST /v1beta/models/{model}:streamGenerateContent` → 404 | the Gemini-native streaming surface (SSE, no `[DONE]`) |
| `llm_translation/test_passthrough_e2e` Anthropic / OpenAI-prefix cost logging (3) | 200, but the spend row is keyed `req-…` with `call_type: passthrough:<provider>` | row found by the upstream id (`msg_…` / `chatcmpl-…`) with `call_type == "pass_through_endpoint"` |
| `llm_translation/test_passthrough_e2e` `/openai_passthrough/v1/*` (4) | 404 | the prefix for files, batches, responses and embeddings, with usage-accurate spend rows |
| `llm_translation/test_realtime_http_e2e` (2) | unauthenticated `POST /v1/realtime/client_secrets` and `/calls` → 404 | 401 / 403 (the routes, or the auth gate before the 404) |

The errored case: `llm_translation/test_messages_e2e::test_messages_returns_completion` passes its call; its
fixture's teardown then fails `/model/new` because `AWS_ACCESS_KEY_ID` is not set (environment, not the gateway).

### Effect on the selection

`selected.txt` gained 30 module paths (6 `guardrails`, 2 `logging`, 20 `llm_translation`, 2 `claude_code`);
`deselected.txt` gained 124 entries (`needs-real-provider` 115, `litellm-internal:cost-map` 7,
`gap:supported-endpoints-gate` 1, `out-of-scope:needs-vllm-server` 1). `codex` and `mcp` have no runnable case and
are not selected. Collected / deselected / selected went from 363 / 91 / 272 to 642 / 270 / 372; the 272 previously
selected node ids are unchanged (verified by collection, not by re-running them). The 100 newly selected cases are
the 88 runnable ones plus 12 that skip themselves upstream. The 22 failing runnable cases were left selected on
purpose — they are real compatibility gaps — so the next full run will report them as failures until the fixes
above land.

Judgement calls a reader may want to flip: the four cases for guardrail types stllm rejects by design
(`block_code_execution`, `tool_permission`) and the nine cases whose route does not exist are kept as failures
rather than filed under `gap:*`; ten request-validation cases whose 4xx comes from the real provider (the mock
accepts anything) are filed as `needs-real-provider`. A run that includes the `claude_code` cases writes
`compat-results.json` and `compat-rate-limit-summary.json` into `$LITELLM_SRC/tests/e2e`.

Not determined: whether the CLI-driven `claude_code` / `codex` cases could pass with the locally installed CLIs
(not driven); the exact provider split inside two mixed `llm_translation` groups.
