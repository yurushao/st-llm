# LiteLLM conformance run

Runs LiteLLM's own black-box proxy tests against `stllm` to measure how far it behaves like the LiteLLM proxy.
The harness only *references* a LiteLLM checkout (`LITELLM_SRC`); no LiteLLM file is copied into this repository.

Results in this document were produced against LiteLLM commit `7c04b09b` (2026-12-09 PST / 2026-12-10 UTC).

## Run it

```bash
LITELLM_SRC=/path/to/litellm conformance/run.sh            # everything in selected.txt minus deselected.txt
CONF_ONLY="management other" conformance/run.sh            # a subset of paths
conformance/run.sh -- -k regenerate --tb=short             # extra pytest arguments after --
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

- `out-of-scope:*` — LiteLLM-specific features stllm intentionally does not have (projects below teams, the
  auto / complexity router, MCP, LiteLLM's dashboard login and session tokens, assorted LiteLLM admin endpoints
  such as runtime fallback management, the JWT key-mapping table, the credential store), or cases that need
  infrastructure the run does not have (`out-of-scope:jwt-sso`: stllm implements JWT/OIDC, but these cases drive a
  Keycloak realm; `out-of-scope:needs-redis`);
- `gap:*` — LiteLLM capabilities stllm lacks today; the routes do not exist, so running the case says nothing more.
  What is left: the request queue (`/queue/chat/completions`, whose module fixture gates three cases), health-check
  probes written as spend rows, and the session view of the spend log;
- `needs-real-provider` — cannot be satisfied by a mock (provider-specific billing, Bedrock, Azure content filter…);
- `litellm-internal:*` — asserts a LiteLLM implementation detail stllm deliberately does not imitate:
  `cost-map` (the case prices a model from LiteLLM's bundled cost map; stllm prices come from its own
  configuration — this also keeps the four access-group pooled-budget cases out, whose models are registered
  without prices) and `router-semantics` (the case needs weight 0 to be an ordinary candidate outside
  simple-shuffle and a deployment `tpm` not to be enforced under simple-shuffle; stllm treats weight 0 as
  backup-only and enforces deployment limits under every strategy). The features themselves — pooled access-group
  budgets, `/cost/estimate`, the per-request `routing_strategy` override — are implemented and covered by stllm's
  own Go end-to-end tests.

Everything not listed runs, and a failure there is a conformance failure.

### Suites not selected

Each of these was tried against the mock stack on 2026-12-10 before being left out:

| `tests/e2e` suite | Collected | Outcome of the trial run / reason |
|---|---:|---|
| `batches` (other 43 cases) | 43 | The suite's session fixture registers Azure, Vertex AI and Bedrock batch deployments through `/model/new`; stllm has no Vertex AI / Bedrock provider, so the fixture fails and every dependent case errors on setup (35 errors, 2 failures, 6 upstream skips in the trial). The 3 fixture-independent cases pass and are selected. |
| `guardrails` | 31 | 30 failed, 1 upstream skip: the cases configure LiteLLM's guardrail registry (`/guardrails`, Presidio, Bedrock guardrails, OpenAI moderation); stllm's guardrails are configured in its own config file. |
| `logging` | 28 + 1 module importing `litellm` | 0 passed: delivery to Datadog, S3, GCS, OTEL collectors and Langfuse cloud, and LiteLLM's Prometheus metric names. |
| `llm_translation`, `claude_code`, `codex` | 756 | Trial run stopped after 9 minutes at about half of the cases, the large majority failing: real-provider wire behaviour (OpenAI / Anthropic / Bedrock / Vertex / Azure accounts) and the real Claude Code / Codex CLIs. Not counted, not claimed. |
| `mcp`, `a2a` | 17 | MCP gateway, agent-to-agent protocol (not implemented) |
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
- **Database.** SQLite in a temp directory; no Redis. Cases that need Redis are deselected.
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
  `e2e-alias-rl-alias` (the configuration `test_model_group_alias_rate_limit_e2e.py` asks the proxy to have).
- **Per-key Prometheus series.** stllm exports LiteLLM-compatible per-key metric families only when
  `logging.metrics_per_key` is on (default off: one series per virtual key is unbounded cardinality unless capped).
  `config.yaml` turns the opt-in on, so `test_one_request_lands_the_same_spend_on_every_surface`, which reads
  `litellm_spend_metric_total{hashed_api_key=…}` from `/metrics/`, passes *with the switch on*. With stllm's
  default the case fails at that last read (the spend-log, key, team and usage-export surfaces still agree).
- **Reruns.** The upstream `pytest.ini` reruns network/5xx failures once; this harness passes `--reruns 0`.
- **Poll timeout.** `E2E_POLL_TIMEOUT` is 30 s here (upstream default 120 s). One case cannot pass with 30 s on any
  proxy (`test_rpm_limit_resets_after_window` waits for a 60 s window); see the failures below.
- **Run time.** The multi-window budget cases wait for real 30 s windows to elapse; a full run takes about 13 minutes.

## Result of the last run (2026-12-10 03:10 PST / 11:10 UTC)

All numbers in this section come from one full run of `conformance/run.sh` (LiteLLM commit `7c04b09b`).

359 cases are in the selection (356 collected in the five suites + 3 `batches` cases); 121 are deselected
(`deselected.txt`), 238 ran: **230 passed, 2 failed, 6 skipped**.

| suite | passed | failed | skipped | run | deselected |
|---|---:|---:|---:|---:|---:|
| access_control | 19 | 0 | 0 | 19 | 4 |
| batches (3 selected cases) | 3 | 0 | 0 | 3 | — |
| management | 90 | 0 | 0 | 90 | 43 |
| other | 6 | 0 | 0 | 6 | 24 |
| quota_management/budgets | 38 | 0 | 2 | 40 | 4 |
| quota_management/ratelimit | 6 | 1 | 1 | 8 | 3 |
| quota_management/spend_tracking | 56 | 0 | 1 | 57 | 21 |
| router | 12 | 1 | 2 | 15 | 22 |
| **total** | **230** | **2** | **6** | **238** | **121** |

Deselected by class: `out-of-scope:*` 87 (jwt-sso 39, auto-router 14, litellm-admin-misc 11, mcp 10, projects 5, litellm-ui 5, needs-redis 3), `gap:*` 5 (spend-reporting-extended 5),
`needs-real-provider` 21, `litellm-internal:*` 8 (cost-map 6, router-semantics 2).

The skips are upstream's own `pytest.skip`: `test_end_user_model_max_budget_enforces_per_model_rpm` (upstream
marks it a product gap), `test_cold_counter_reseed_keeps_counter_equal_to_db_spend` (needs Redis),
`test_strict_mode_blocks_saturated_priority_but_serves_the_other` (LIT-5118),
`test_terminal_batch_cost_row_joins_the_retrieving_key` (no cost row for a $0 batch), and the two per-request
routing-strategy cases upstream disabled itself (`test_latency_based_routes_around_deployment_that_times_out`,
`test_least_busy_avoids_deployment_with_request_in_flight`, LIT-7682).

### The 2 failures

| Case | Cause | Status |
|---|---|---|
| `ratelimit/test_rate_limit_e2e::test_rpm_limit_resets_after_window` | Two things. (1) The case waits for a key with `rpm_limit: 1` to recover and requires that to take at least 55 s, but polls for `E2E_POLL_TIMEOUT`, which this harness sets to 30 s: it cannot pass here on any proxy. (2) Window semantics differ on purpose: LiteLLM opens a fixed 60 s window at the first request; stllm uses a sliding-window counter over clock-aligned minutes (previous minute weighted by overlap), which cannot be burst to twice the limit at a window boundary. For very small limits the estimate is conservative: a key with `rpm_limit: 1` recovers between 60 s and 120 s after its request. The 429 body, `Retry-After` and the limit headers this case also checks do pass (the two sibling cases pass). | Deliberate difference, documented in the README's known limitations. |
| `router/test_reliability_cooldowns_e2e::test_5xx_trips_cooldown_then_recovers` | The case builds its "always 500" deployment by pointing a deployment at this same proxy fronting an unreachable address. LiteLLM answers an unreachable upstream with 500; stllm answers 502 Bad Gateway, so the first assertion (`== 500`) fails before the cooldown behaviour is looked at. The same cooldown / zero-weight-backup behaviour is exercised by the 429, 401 and timeout variants, which pass. No client-compatibility reason to change it was found: the OpenAI and Anthropic SDKs retry 500 and 502 alike, and 502 tells an operator the fault is upstream of the gateway. | Deliberate difference, documented in the README's known limitations. |

### What changed since the previous run

The previous documented run had 204 cases running with 197 passed and 3 failed. What moved into the passing set:
multi-window budgets on keys and teams (`budget_limits`, enforcement and per-window reset), organizations
(`/organization/*`, organization budgets capping their teams, the organization cap on a team administrator's budget
edits, `/organization/daily/activity`), tag management and tag budgets, `budget_id` on keys, key
`budget_fallbacks`, `/model/block` and `/model/unblock`, LiteLLM's `/audit` read API (including the audit rows of
keys deleted with their user, team or membership), `/openapi.json`, `/callbacks/list`,
`/global/activity/exceptions/deployment`, and the per-key Prometheus series (opt-in, on in this run). User deletion
now deletes the user's keys, which two of the audit cases depend on.

### Formerly "stored but not enforced"

`soft_budget` (keys, teams, users, reusable budgets linked through `budget_id`, organizations, tags, access groups)
now raises one `budget` alert per budget window when spend crosses it and never blocks; `/key/info` and
`/team/info` report `soft_budget_exceeded`. A customer's `default_model` is validated on write (it must be a
configured model, 422 otherwise, as in LiteLLM) and is used when the customer is restricted to a region in which
the requested model has no deployment; the substitute is subject to the calling key's model access.
