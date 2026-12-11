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
(per-test seconds, default 180), `CONF_KEEP_TMP=1`, `E2E_POLL_TIMEOUT` (default 30 s in the main phase; upstream default
is 120 s), `CONF_PHASES` (default `main fixed-window`; see "Phases" near the end of this document).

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

### The 2 failures (same in both modes; state of each as of 2026-12-10 in the last column)

| Case | Cause | Status |
|---|---|---|
| `ratelimit/test_rate_limit_e2e::test_rpm_limit_resets_after_window` | The case waits for a key with `rpm_limit: 1` to recover and requires that to take at least 55 s, but polls for `E2E_POLL_TIMEOUT`, which the main phase of this harness sets to 30 s: it cannot pass there on any proxy, and it keeps failing in the main phase. Since 2026-12-10 `run.sh` also runs it in a separate, separately reported phase (`fixed-window`, see "Phases" below): a second gateway with `rate_limit.algorithm: fixed` (LiteLLM's window semantics, an stllm option) and the upstream default `E2E_POLL_TIMEOUT` of 120 s, where it passes in about 60 s. With the default sliding window and a 120 s timeout it passes usually but not always (recovery between 60 s and 120 s after the request, depending on where in the clock minute it landed). | Main phase: fails (harness limit, kept on purpose). Phase `fixed-window`: passes. The two results are never merged. |
| `router/test_reliability_cooldowns_e2e::test_5xx_trips_cooldown_then_recovers` | The case builds its "always 500" deployment by pointing a deployment at this same proxy fronting an unreachable address. LiteLLM answers an unreachable upstream with 500 (`APIConnectionError.status_code`); stllm answers 502 Bad Gateway by default, so the first assertion fails before the cooldown behaviour is looked at. Since 2026-12-10 there is a switch, `router.connect_error_status: 500` (default 502), and `config.yaml` of this harness sets it — like `router.timeout_status: 408` — because the run measures LiteLLM compatibility. | **Passes only with the switch.** With stllm's default (502) it fails at its first assertion; the default was not changed (502 tells an operator the fault is upstream of the gateway, and SDKs retry both). |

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
| `guardrails` | 31 | 9 → 6 (OpenAI moderation 5, Vertex 1; the 3 Gemini tool-call cases now run on the mock, see "Guardrails and logging: re-run") | 7 (Bedrock ApplyGuardrail) | 4 (`/policies` 2, `custom_code` 2) | 1 | 0 | 10 → 13 | 2 → 13 | 8 → 0 |
| `logging` | 28 | 0 | 26 (OTEL collector + Jaeger 11, Datadog 8, Langfuse 3, S3 3, GCS 1) | 0 | 0 | 0 | 2 | 1 → 2 | 1 → 0 |
| `claude_code` | 97 | 9 (Bedrock 5, Azure AI 2, Vertex 2) | 72 (the `claude` CLI) | 0 | 14 | 0 | 2 | 2 | 0 |
| `codex` | 119 | 6 | 96 (`codex exec`) | 0 | 17 | 0 | 0 | – | – |
| `llm_translation` | 540 | 417 → 410 (3 realtime client-secret cases now run on the mock, 4 translation-session cases are filed as `gap:realtime-translations`; see "llm_translation, router, quota_management: re-run") | 8 (litellm SDK in-process 4, Zapier MCP token 3, live vLLM 1) | 0 | 22 | 18 | 75 (74 selected) → 78 (all selected) | 60 → 78 | 13 (+1 errored in its own fixture's teardown) → 0 |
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

## Guardrails and logging: re-run (2026-12-10, 08:39 PST / 16:39 UTC)

Only the `guardrails` and `logging` modules of `selected.txt` were run for this section (private ports,
`CONF_PORT=4300 CONF_MOCK_PORT=4310`, `CONF_ONLY` set to the eight module paths); the global numbers above are not
changed by it and the full suite has not been re-run on this tree.

| suite | before: passed / failed / run | after: passed / failed / run |
|---|---:|---:|
| `guardrails` | 2 / 8 / 10 | 13 / 0 / 13 |
| `logging` | 1 / 1 / 2 | 2 / 0 / 2 |

What changed in the gateway: the `tool_permission` and `block_code_execution` guardrail types; per-request guardrail
selection (`guardrails`), key and team `metadata.guardrails`, the team / key exemption
`metadata.disable_global_guardrails`; `guardrail_information` with `include_guardrail_response`; the
`x-litellm-applied-guardrails` header; an English "Content blocked by guardrail" marker in block messages;
`POST /v1/images/edits`; `litellm_request_queue_time_seconds`.

What changed in the selection: the two `deselected.txt` lines for `test_pre_call_allows_permitted_tool` and
`test_pre_call_allows_permitted_flat_tool[messages|responses]` (3 cases, previously `needs-real-provider`: "the model
must call the permitted tool") were removed. `mockllm` now honours a forced tool choice the way a provider does
(`tool_choice: "required"` / a named function on chat completions, `{"type": "any" | "tool"}` on messages: it calls the
first declared / the named tool once), so these cases are satisfied without a real model. They pass.

Notes for reading these passes:

- `test_queue_time_histogram_records_an_observation` needs `logging.metrics_per_key: true` (already on in `config.yaml`
  for the spend-surface case). stllm observes the time from arrival to the first upstream attempt; LiteLLM observes
  arrival to the start of pre-call processing. The case only requires an observation on the key's series.
- `test_blocks_execution_request_but_allows_explanation` and `test_flag_returns_guardrail_information…` poll for
  propagation; on stllm the replica that takes `POST /guardrails` applies it at once, so they pass on the first call.
- Block responses name the guardrail and the category but not the matched keyword (LiteLLM echoes it); the cases accept
  either "content blocked" or the keyword.

Still not runnable from this suite, unchanged: Bedrock guardrails (7, need AWS), OpenAI moderation (5) and the Vertex
video case (1) need real providers, `/policies` (2) and `custom_code` (2) are not implemented, and
`test_request_naming_an_unknown_guardrail_fails_closed` is skipped upstream (stllm answers 400 "Guardrail not found";
covered by its own tests).

## Guardrails: policies, custom_code, Bedrock, OpenAI moderation (2026-12-10, 10:00 PST / 18:00 UTC)

The whole `guardrails` directory (31 collected cases, selected or not) was run before and after this work on private
ports (`CONF_PORT=4320 CONF_MOCK_PORT=4330 CONF_ONLY=guardrails CONF_PHASES=main`). The global numbers at the top of
this document are not changed by it and the full suite has not been re-run on this tree.

| `guardrails` (all 31 cases) | passed | failed | upstream skip |
|---|---:|---:|---:|
| before | 16 | 14 | 1 |
| after | 29 | 1 | 1 |

`selected.txt` now lists every guardrails module except `test_key_guardrail_video_e2e.py`; with that selection the
suite is 29 passed / 0 failed / 1 skipped (30 run).

What the 13 newly passing cases exercise, and against what:

| Cases | Gateway feature | Upstream |
|---|---|---|
| `test_policy_inherited_guardrail_e2e` (2) | `/policies`, `/policies/attachments`, tag-scoped attachment, inheritance with a model condition, `x-litellm-applied-guardrails` | none (keyword guardrails) |
| `test_responses_pre_call_block_stream_e2e` (2) | `custom_code` guardrail: the case's Python source is compiled by stllm's own interpreter (a strict subset of Python, `internal/guardrail/rulelang`); a pre-call `block()` answers 200 with a completed assistant message, streamed and not | none |
| `test_bedrock_guardrail_e2e` (6), `test_streaming_guardrail_e2e` (1) | `bedrock` guardrail: SigV4-signed ApplyGuardrail, pre / during / post call, the held-back stream (a blocked stream is an HTTP 400 with no model text) | `mockllm`'s fake of ApplyGuardrail: verifies the SigV4 signature with an independent implementation; blocks the word `FORBIDDENWORD` (word policy) and any text mentioning sourdough (denied topic), which is what the cases send |
| `test_openai_moderation_guardrail_e2e` (2) | `openai_moderation` guardrail with `api_key: os.environ/OPENAI_API_KEY` and the endpoint taken from `OPENAI_API_BASE` | `mockllm`'s `/v1/moderations`: a keyword stand-in for the classifier |

Reading these passes honestly:

- The Bedrock and moderation cases prove the gateway's side of the contract — the request it sends, the signature,
  how it turns a verdict into a response on each surface — **not** that a real Bedrock guardrail or OpenAI's
  classifier would flag these prompts. The fakes return the verdict the cases expect because they were written to
  flag exactly these texts; no real AWS or OpenAI account was used. `run.sh` passes the fake's credentials
  (`AWS_ACCESS_KEY_ID`, …, `AWS_BEDROCK_RUNTIME_ENDPOINT`) and the two `BEDROCK_GUARDRAIL_*` variables the cases read.
- `test_openai_moderation_category_matrix_e2e` (3 cases) already "passed" before this work for the wrong reason: the
  guardrail could not reach a moderation endpoint, failed closed with a 400, and the guardrail name in the message
  happened to contain "moderation". They now pass because the fake flags each of the six prompts.
- Database guardrails now run in creation order (LiteLLM: registration order) instead of name order. The second policy
  case depends on it: it expects the parent guardrail in `x-litellm-applied-guardrails` although the child's guardrail
  is the one that blocks, which holds when the parent, registered first, runs first. stllm, like LiteLLM, stops at the
  first blocking guardrail.
- The cases poll for propagation; on stllm the replica that takes a write applies it at once, so they pass on the first
  call.

Still not passing / not run:

- `test_key_guardrail_video_e2e` (1, not selected): `/v1/videos` on a Vertex deployment — no such route, needs a real
  provider. (Update 2026-12-10 18:45 PST: the route exists now; the case is still not run, see "Object APIs and
  auxiliary endpoints" at the end of this document.)
- `test_request_naming_an_unknown_guardrail_fails_closed` (1): skipped upstream ("stage red"). stllm answers 400
  "Guardrail not found"; covered by its own tests.
- `quota_management/.../test_bedrock_guardrail_cost_reaches_persisted_spend_row` stays deselected, now as
  `gap:guardrail-cost`: see `deselected.txt`.

No `tests/e2e` case exercises prompt management (`/prompts`, `prompt_id`): the only mentions are Playwright specs of
LiteLLM's dashboard (`ui/tests/prompts/*`). Their HTTP calls are replayed in the gateway's own tests
(`TestPromptLiteLLMUIE2ECases`).

## llm_translation, router, quota_management: re-run (2026-12-10, 08:39 PST / 16:39 UTC)

Only the `llm_translation` modules of `selected.txt`, `router` and `quota_management` were run for this section, before
and after the provider / pass-through / realtime work, on private ports (`CONF_PORT=4317 CONF_MOCK_PORT=4318`,
`CONF_ONLY` set to those paths). The global numbers at the top of this document are not changed by it.

| suite | before (07:53 PST / 15:53 UTC): passed / failed / skipped / run | after: passed / failed / skipped / run |
|---|---:|---:|
| `llm_translation` | 66 / 8 / 12 / 86 | 78 / 0 / 12 / 90 |
| `quota_management/budgets` | 38 / 0 / 2 / 40 | 38 / 0 / 2 / 40 |
| `quota_management/ratelimit` | 6 / 1 / 1 / 8 | 6 / 1 / 1 / 8 |
| `quota_management/spend_tracking` | 59 / 0 / 1 / 60 | 59 / 0 / 1 / 60 |
| `router` | 23 / 1 / 3 / 27 | 23 / 1 / 3 / 27 |
| **these paths** | **192 / 10 / 19 / 221** | **204 / 2 / 19 / 225** |

The two failures left are the ones described under "The 2 failures" above (`test_rpm_limit_resets_after_window`: the
harness poll timeout; `test_5xx_trips_cooldown_then_recovers`: 502 instead of LiteLLM's 500 for an unreachable upstream).

The eight `llm_translation` failures of the "before" run, and what made each pass:

| Case | What changed in the gateway |
|---|---|
| `test_audio_transcriptions_e2e::test_missing_model_returns_error` | one wording for a missing model on every endpoint, JSON or multipart: "缺少必填参数 model (model is required; Invalid model name passed in model=None)" |
| `test_custom_pricing_e2e::test_custom_pricing_is_billed_at_configured_rate[gemini]` | every priced spend row carries `metadata.cost_breakdown` (input / output / cache / reasoning components, rates, pricing source) |
| `test_embedding_only_supported_endpoints_e2e::test_chat_completions_without_a_fallback_are_refused_by_the_gateway` | `model_info.supported_endpoints` + `enforce_supported_endpoints` (and non-chat `mode`s) are enforced before any upstream call, with LiteLLM's message |
| `test_google_native_e2e::test_stream_generate_content_frames_sse_the_way_google_sdks_expect` | the Gemini API surface at the gateway root (`/v1beta/models/{model}:generateContent`, …), here translated to the mock's OpenAI-compatible upstream |
| `test_passthrough_e2e::TestOpenAIPassthroughPrefix` (2: file upload, batch listing with a plain key) | no code path was relaxed by default: `general.passthrough_account_resources: any` is set in `config.yaml` (see below) |
| `test_realtime_http_e2e::test_client_secret_missing_auth_is_denied`, `::test_calls_without_auth_is_denied` | the Realtime HTTP routes exist and authenticate (401) |

Changes to the selection (`deselected.txt`), +4 cases run:

- removed: `test_chat_completions_with_a_fallback_are_answered_by_the_fallback` (was `gap:supported-endpoints-gate`; the
  gate exists, the embedding-only deployment refuses and the fallback answers), `test_create_client_secret`,
  `test_top_level_null_is_dropped_and_nested_null_is_kept` and the `[openai]` parameter of
  `test_transcription_session_runs_on_the_deployment_model` (were `needs-real-provider`). The last three are served by a
  new `mockllm` fake of `POST /v1/realtime/client_secrets` that mints `ek_mock_…` secrets, echoes the session and rejects
  a top-level `model` or a null at the top of the session. What these passes show is the gateway's side: authentication,
  model mapping into the session, null handling, and that the caller receives a gateway token instead of the provider's
  secret. They say nothing about the real provider's behaviour.
- re-filed as `gap:realtime-translations` (4 cases; implemented later the same day, see the last section of this
  document): the translation-session cases. `/v1/realtime/translations/*` is not
  implemented. One of them (`test_translation_session_on_the_realtime_route_is_rejected`) would pass — stllm answers 400
  naming the translations endpoint — but only because translation sessions are refused altogether, so it stays out.
- unchanged: `test_generate_content_returns_response_cost_header` stays under `litellm-internal:cost-map` (the route is
  served; the model is registered without prices and the case wants a cost above zero).

`config.yaml` gained two switches, both documented settings rather than test hooks:

- `general.google_native_stream_default: sse`. The case sends `:streamGenerateContent` without `?alt=sse` and requires
  `text/event-stream`. Google's API answers such a request with a streamed JSON array, and that is stllm's default; LiteLLM
  always answers SSE. With the default the case fails on the content type only. Google's SDKs always send `alt=sse`.
- `general.passthrough_account_resources: any`. Pass-through requests that name no model (files, batches, listings) act
  on the provider account as a whole, so stllm admits only administrators by default; LiteLLM admits every key. `any` is
  the setting for gateways whose provider accounts serve one tenant, which is what this stack is. With the default the
  two `TestOpenAIPassthroughPrefix` cases fail with 403 — the deliberate difference described in the README.

The 12 skipped `llm_translation` cases were re-read: every one is upstream's own unconditional skip ("stage red: product
gap" markers on LiteLLM's side for 500-instead-of-400 validation cases and the pass-through header contract, an unknown
response id returning 400, and two Vertex partner models the upstream project cannot reach). None is a gateway behaviour
to fix; they cannot be made to run from here.

## Phases (2026-12-10)

`run.sh` runs up to two phases (`CONF_PHASES`, default `main fixed-window`), each with its own gateway process, its
own database and its own section of `results/summary.md`:

| Phase | What runs | Stack | Report |
|---|---|---|---|
| `main` | the selected suites minus `deselected.txt` | `config.yaml` as it is (sliding-window rate limiter), `E2E_POLL_TIMEOUT=30` | `results/junit.xml`, section "Phase main" — every suite number in this document refers to this phase |
| `fixed-window` | one case: `quota_management/ratelimit/test_rate_limit_e2e.py::TestKeyRateLimits::test_rpm_limit_resets_after_window` | a second gateway started from the same config copy with `rate_limit.algorithm: fixed`, fresh database, and the upstream harness's default `E2E_POLL_TIMEOUT` (120 s) | `results/junit-fixed-window.xml`, section "Phase fixed-window" — reported separately, never added to the main totals |

The case also stays in the main phase, where it fails: nothing is hidden by the second phase. The phase is skipped
(and says so) when `CONF_ONLY` selects paths that do not contain the case, fails when the case is not collected (a
rename upstream), and adds about 65 s to a run. `CONF_PHASES=main` restores the single-phase behaviour.

## Provider breadth, realtime translations, status switches: re-run (2026-12-10, 10:18 PST / 18:18 UTC)

Only the `llm_translation` modules of `selected.txt`, `router` and `quota_management` were run for this section, on
private ports (`CONF_PORT=19520 CONF_MOCK_PORT=19530`, `CONF_ONLY` set to those paths). "Before" is the "after" column
of the previous section (same LiteLLM commit, same paths, measured at 08:39 PST on the tree this work started from);
it was not re-measured. The global numbers at the top of this document are not changed by this section and the full
suite has not been re-run on this tree.

| suite | before: passed / failed / skipped / run | after, phase `main`: passed / failed / skipped / run |
|---|---:|---:|
| `llm_translation` | 78 / 0 / 12 / 90 | 81 / 0 / 12 / 93 |
| `quota_management/budgets` | 38 / 0 / 2 / 40 | 38 / 0 / 2 / 40 |
| `quota_management/ratelimit` | 6 / 1 / 1 / 8 | 6 / 1 / 1 / 8 |
| `quota_management/spend_tracking` | 59 / 0 / 1 / 60 | 59 / 0 / 1 / 60 |
| `router` | 23 / 1 / 3 / 27 | 24 / 0 / 3 / 27 |
| **these paths** | **204 / 2 / 19 / 225** | **208 / 1 / 19 / 228** |

Phase `fixed-window` of the same run: 1 passed / 0 failed / 1 run (`test_rpm_limit_resets_after_window`, 60.5 s).
In the first run of that phase the case's class name in `run.sh` was wrong and nothing was collected; the name was
corrected, the phase now fails when it collects nothing, and the phase was run again on its own
(`CONF_PHASES=fixed-window CONF_ONLY=quota_management`, 16:56 PST / 00:56 UTC on the 11th) — the number above is
from that second run. A complete two-phase run of the same paths on the final tree (17:24 PST / 01:24 UTC on the
11th) reproduced both results in one invocation: phase `main` 208 / 1 / 19 / 228, phase `fixed-window` 1 passed.

What changed:

- `router`: `test_5xx_trips_cooldown_then_recovers` passes **with `router.connect_error_status: 500` set in
  `config.yaml`** (new switch; stllm's default stays 502 and the case fails with the default).
- `quota_management/ratelimit`: unchanged in the main phase (the one failure is `test_rpm_limit_resets_after_window`
  under a 30 s poll timeout and the sliding window); it passes in the separate `fixed-window` phase.
- `llm_translation`: +3 cases run and pass — the translation-session cases formerly filed as
  `gap:realtime-translations` (`test_translations_route_mints_a_french_translation_session[openai]`,
  `test_translation_token_is_refused_by_the_realtime_calls_route`,
  `test_translation_session_on_the_realtime_route_is_rejected`). `/v1/realtime/translations/client_secrets`,
  `/v1/realtime/translations` (WebSocket) and `/v1/realtime/translations/calls` now exist. The upstream is a new
  `mockllm` fake of OpenAI's translation routes, written from the API reference (it mints `ek_tr_mock…` secrets, echoes
  the session with `type: "translation"`, refuses fields a translation session does not have). The passes show the
  gateway's side — authentication, model mapping, the gateway token, and that a token is bound to the kind of
  session it was minted for — and nothing about the real provider. The `[azure]` parameter of the first case stays
  deselected (`needs-real-provider`: it needs `AZURE_API_BASE` / `AZURE_API_KEY`). The category
  `gap:realtime-translations` no longer exists in `deselected.txt`.

Not covered by any case of these suites (covered by stllm's own tests only): duration billing of translation
sessions, the rerank dialects and the native provider adapters (Cohere, DashScope native, watsonx, Replicate,
SageMaker), the Kafka log sink. The `llm_translation` cases that register Cohere / Azure AI Foundry deployments remain
`needs-real-provider`.

## Object APIs and auxiliary endpoints (2026-12-10, 18:45 PST / 2026-12-11 02:45 UTC)

stllm gained `/v1/videos`, `/v1/vector_stores`, `/v1/fine_tuning/jobs`, the Assistants API, `/v1/containers`,
`/v1/moderations`, `/v1/ocr`, `/v1/search`, `/v1/responses/compact`, `/utils/token_counter` and
`/utils/transform_request`. The `tests/e2e` modules that exercise these routes were re-evaluated. The run below is a
subset run on private ports (`CONF_PORT=14400 CONF_MOCK_PORT=14410 CONF_PHASES=main`, the four modules named in the
table); the global numbers earlier in this document were **not** re-measured and do not include it.

| Module | Cases | Before | Now | Fake behind it |
|---|---:|---|---|---|
| `llm_translation/test_vector_stores_e2e.py` | 5 | not selected | 3 passed, 2 skipped upstream ("stage red") | `mockllm` `/vector_stores` (create / list / retrieve / delete, attach a Files API file, keyword search over the attached file's real content, OpenAI's static-chunking validation) |
| `llm_translation/test_moderations_e2e.py` | 3 | not selected | 2 passed, 1 skipped upstream | `mockllm` `/moderations`: a keyword stand-in for the classifier (the same fake the moderation guardrail cases use) |
| `llm_translation/test_containers_e2e.py` | 3 | not selected | 1 passed (`TestOpenAIContainerFiles`), 2 deselected (`needs-real-provider`: Azure credentials and a container created by Azure's hosted code interpreter) | `mockllm` `/containers` and container files (upload, list, read back byte-exact, delete) |
| `llm_translation/test_responses_e2e.py` (regression check: the Responses path now checks referenced objects) | 6 run | selection unchanged (not re-measured before the change) | 5 passed, 1 skipped upstream | — |

Subset result: **11 passed, 0 failed, 4 skipped upstream** (6 of the passes and 3 of the skips are new).

What the new passes prove and what they do not:

- They prove the gateway's side: routing of model-less calls to the default `openai` provider, the ownership index
  (the list case reads back only what the key created), file attachment with ownership check, pass-through of
  search and of container file content.
- They do not prove anything about a real vector index, a real moderation classifier or a real container runtime:
  the fakes are keyword / storage stand-ins written from the API reference.

Still not run, with the reason for each:

- `guardrails/test_key_guardrail_video_e2e.py` (1): the fixture registers a Vertex AI deployment whose
  `vertex_project` / `vertex_location` / `vertex_credentials` are `os.environ/...` references. The run has no
  Vertex credential, and stllm does not resolve environment references in `vertex_project` / `vertex_location`
  (tried with a throwaway service-account key: registration answers 400 `vertex_location 无效`). The behaviour the
  case is about — a key-attached guardrail blocks a `/v1/videos` prompt before any provider is called — is covered
  by stllm's own `TestVideoAccessBudgetResidencyGuardrails`, on an OpenAI-format deployment.
- `test_responses_compact_returns_compacted_conversation` (1, stays `needs-real-provider`): tried against the mock
  — the route answers, but the case then asks the model to recall a fact from the compacted conversation, which an
  echo mock cannot do.
- `llm_translation/test_ocr_rust_e2e.py` (not selected): registers Mistral / Azure AI / Vertex / Cohere OCR
  deployments and asserts the text recognised from a real PDF; stllm's `/v1/ocr` only speaks the Mistral OCR shape
  and a mock cannot read a document.
- `llm_translation/test_token_counter_gemini_contents_e2e.py`, `test_count_tokens_source_e2e.py` (not selected):
  assert provider-side counting (`count_source == "provider"`, `original_response.totalTokens`);
  stllm's `/utils/token_counter` and `/v1/responses/input_tokens` return the gateway's own estimate.
- No `tests/e2e` case calls the assistants / threads, fine-tuning, search, evals or `/utils/transform_request`
  routes, and none drives a video job beyond the guardrail block; these are covered by stllm's own e2e tests only
  (`internal/server/*_e2e_test.go`) and, for videos, by one real job on TokenJet (see README.md).

## Gateway-managed vector stores, RAG, evals, skills (2026-12-10 PST / 2026-12-11 UTC)

stllm gained gateway-managed vector stores on self-hosted backends (OpenSearch / Elasticsearch, Milvus, pgvector),
retrieval in chat / responses (`vector_store_ids`, `file_search`), `/v1/rag/ingest`, `/v1/rag/query`,
`/vector_store/*`, `/v1/evals` and `/v1/skills`. `tests/e2e` was searched for cases touching these routes
(`grep -rlE "vector_store|/rag/|file_search|/evals|/skills|/indexes"` over `tests/e2e`): the only module is
`llm_translation/test_vector_stores_e2e.py`, already selected. There is no `tests/e2e` case for RAG, `file_search`
retrieval, evals, skills or `/v1/indexes` (LiteLLM covers those only in `tests/integration`, which is not run here —
see "Not attempted"), so no new case could be selected and no `CONF_*` container mode was added: the vector database
backends are verified by stllm's own suites against real containers instead (README.md, "对真实服务的验证情况").

Subset run on private ports (`CONF_PORT=14600 CONF_MOCK_PORT=14610 CONF_PHASES=main`), regression check of the modules
whose routes changed: the vector store routes now dispatch managed ids, `/v1/responses` and `/v1/chat/completions`
gained the retrieval hook, `/v1/messages` and the pass-through gained the `container.skills` check.

| Module | Cases run | Result |
|---|---:|---|
| `llm_translation/test_vector_stores_e2e.py` | 5 | 3 passed, 2 skipped upstream ("stage red") — unchanged |
| `llm_translation/test_responses_e2e.py` | 6 | 5 passed, 1 skipped upstream — unchanged |
| `llm_translation/test_messages_e2e.py` | 4 | 2 passed, 2 skipped upstream |
| `llm_translation/test_containers_e2e.py` | 1 | 1 passed |
| `llm_translation/test_files_batches_contract_e2e.py` | 3 | 3 passed |
| `guardrails/test_tool_permission_guardrail_e2e.py` | 6 | 6 passed |
| `guardrails/test_block_code_execution_guardrail_e2e.py` | 1 | 1 passed |

Subset result: **21 passed, 0 failed, 5 skipped upstream**. The global numbers earlier in this document were not
re-measured. The two "stage red" vector store cases stay skipped by upstream's own marker (they cannot be selected).
