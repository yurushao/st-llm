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
| `quota_management` | 133 | rate limits, budgets, spend tracking |
| `router` | 37 | fallbacks, retries, cooldowns, routing strategies |

Inside those suites, individual cases are removed through `deselected.txt`, one node id per line with a category and
a reason:

- `out-of-scope:*` — LiteLLM-specific or enterprise features stllm intentionally does not have
  (organizations, projects, JWT/SSO, MCP, LiteLLM's dashboard sessions, assorted LiteLLM admin endpoints);
- `gap:*` — LiteLLM capabilities stllm lacks today; the routes do not exist, so running the case says nothing more.
  These are the roadmap candidates;
- `needs-real-provider` — cannot be satisfied by a mock (provider-specific billing, Bedrock, Azure content filter…);
- `litellm-internal:*` — asserts a LiteLLM implementation detail stllm deliberately does not imitate.

Everything not listed runs, and a failure there is a conformance failure.

### Suites not selected

| `tests/e2e` suite | Collected | Reason |
|---|---:|---|
| `llm_translation` | 540 | provider wire-format translation against real OpenAI / Anthropic / Bedrock / Vertex / Azure accounts, plus `/v1/responses`, OCR, realtime, passthrough |
| `claude_code`, `codex` | 216 | drive the real Claude Code / Codex CLIs through the proxy |
| `batches` | 46 | `/v1/batches` + `/v1/files` (not implemented, real providers) |
| `guardrails` | 31 | LiteLLM guardrail registry (`/guardrails`) with Presidio / Bedrock guardrails |
| `logging` | 28 | delivery to Datadog, S3, OTEL collectors, Langfuse cloud |
| `mcp`, `a2a` | 17 | MCP gateway, agent-to-agent protocol |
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
- **Upstream.** `mockllm` answers every model with an echo and deterministic usage. Tests that depend on a real
  provider's behaviour (context-window refusals, content filters, prompt-cache accounting, provider price maps)
  are deselected as `needs-real-provider`.
- **Reruns.** The upstream `pytest.ini` reruns network/5xx failures once; this harness passes `--reruns 0`.

## Result of the last run (2026-12-09 PST / 2026-12-10 UTC)

356 cases are collected in the five selected suites; 245 are deselected (`deselected.txt`), 111 run.

| suite | passed | failed | skipped | run | deselected |
|---|---:|---:|---:|---:|---:|
| access_control | 11 | 0 | 0 | 11 | 12 |
| management | 34 | 4 | 0 | 38 | 95 |
| other | 6 | 0 | 0 | 6 | 24 |
| quota_management/budgets | 16 | 0 | 1 | 17 | 27 |
| quota_management/ratelimit | 2 | 3 | 1 | 6 | 5 |
| quota_management/spend_tracking | 23 | 6 | 0 | 29 | 49 |
| router | 3 | 1 | 0 | 4 | 33 |
| **total** | **95** | **14** | **2** | **111** | **245** |

Deselected by class: `gap:*` 126, `out-of-scope:*` 97, `needs-real-provider` 21, `litellm-internal:*` 1.
The two skips are upstream's own (`pytest.skip`: one needs Redis, one is disabled upstream as LIT-5118).

### The 14 failures

| Cases | Root cause | Where a fix belongs |
|---|---|---|
| `test_spend_tracking_e2e` ×4 (`writes_nonzero_spend_row`, `burst_of_concurrent_calls`, `each_model_on_a_shared_key`, `cache_hit_is_zero_cost_and_suffixed`), `test_spend_surface_consistency` ×1 | LiteLLM's spend-log `request_id` is the response `id` the client received (`chatcmpl-…`, suffixed `_cache_hit` for cache hits). stllm logs its own request id (also sent as `x-request-id` / `x-litellm-call-id`), so a lookup by response id finds nothing. | `store`: persist and filter on the upstream response id. |
| `test_pre_call_rejection_row_attributes_provider_and_model_id` | A request rejected before routing (budget) is logged without provider / deployment id. | `server` + `router` (resolve the would-be deployment for the log row). |
| `test_rate_limit_e2e` ×3 | The 429 body does not carry LiteLLM's text (`Rate limit exceeded for api_key … Limit type: requests … Remaining: N`). Enforcement, 429 and `Retry-After` are correct. `resets_after_window` additionally assumes a window that opens at the first request; stllm uses clock-aligned windows, so a key can recover earlier than 60 s after its first call. | `ratelimit`: expose scope / kind / remaining on the error; decide on window semantics. |
| `test_delete_revokes_info_and_chat_on_every_replica` | LiteLLM keeps deleted keys readable (`/key/info` → `status: "deleted"`); stllm hard-deletes and answers 404. Chat is correctly refused with 401. | `store` (tombstones), if wanted. |
| `test_reset_spend_zeroes_recorded_spend_and_lifts_the_budget_block` | `POST /key/{key}/reset_spend` does not exist; the store has no unconditional spend reset. | `store` + `server`. |
| `test_delete_persists_and_revokes_team_bound_key` | LiteLLM revokes a team's keys when the team is deleted. stllm keeps them working without the team's budget and model limits — deliberate, and stated in the console's delete dialog. | Product decision. |
| `test_non_admin_key_cannot_add_global_model` | 403 is returned; the test also wants LiteLLM's sentence "does not have permission to make this model call". | Wording only. |
| `test_request_timeout_exceeds_deadline` | An upstream timeout is 504 `upstream_timeout` in stllm, 408 in LiteLLM. | Product decision (`provider` / `router`). |
