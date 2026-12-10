#!/usr/bin/env bash
# LiteLLM conformance run for stllm. See README.md.
#   conformance/run.sh                 # run every selected suite
#   conformance/run.sh -- -k budget    # extra pytest args after --
# Env: LITELLM_SRC (LiteLLM checkout), CONF_ONLY (subset of paths), CONF_PORT / CONF_MOCK_PORT (default 4000 / 4010),
#      CONF_RESULTS (output dir), CONF_TEST_TIMEOUT (per-test seconds), CONF_KEEP_TMP=1 (keep temp dir with DB + logs)
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/.." && pwd)"
LITELLM_SRC="${LITELLM_SRC:-/private/tmp/claude-501/s/356600940506/scratchpad/litellm-src}"
PORT="${CONF_PORT:-4000}"   # 4000 is LiteLLM's default proxy port (and the e2e harness default)
MOCK_PORT="${CONF_MOCK_PORT:-4010}"
RESULTS="${CONF_RESULTS:-$HERE/results}"
VENV="$HERE/.venv"

EXTRA=()
if [[ "${1:-}" == "--" ]]; then shift; EXTRA=("$@"); fi

die() { echo "conformance: $*" >&2; exit 2; }

[[ -d "$LITELLM_SRC/tests/e2e" ]] || die "LITELLM_SRC=$LITELLM_SRC has no tests/e2e (set LITELLM_SRC to a LiteLLM checkout)"

port_busy() { lsof -nP -iTCP:"$1" -sTCP:LISTEN >/dev/null 2>&1; }
for p in "$PORT" "$MOCK_PORT"; do
  if port_busy "$p"; then
    lsof -nP -iTCP:"$p" -sTCP:LISTEN >&2 || true
    die "port $p is already in use by the process above; refusing to kill it. Free the port and retry."
  fi
done

echo "== build"
(cd "$REPO" && CGO_ENABLED=0 go build -o bin/stllm ./cmd/stllm && CGO_ENABLED=0 go build -o bin/mockllm ./cmd/mockllm)

echo "== python venv ($VENV)"
if [[ ! -x "$VENV/bin/python" ]]; then
  if command -v uv >/dev/null 2>&1; then uv venv --python 3.12 "$VENV" -q; else python3 -m venv "$VENV"; fi
fi
if command -v uv >/dev/null 2>&1; then
  uv pip install -q --python "$VENV/bin/python" -r "$HERE/requirements.txt"
else
  "$VENV/bin/python" -m pip install -q -r "$HERE/requirements.txt"
fi

TMP="$(mktemp -d "${TMPDIR:-/tmp}/stllm-conformance.XXXXXX")"
MOCK_PID=""; GW_PID=""
cleanup() {
  [[ -n "$GW_PID" ]] && kill "$GW_PID" 2>/dev/null || true
  [[ -n "$MOCK_PID" ]] && kill "$MOCK_PID" 2>/dev/null || true
  wait 2>/dev/null || true
  if [[ "${CONF_KEEP_TMP:-}" == "1" ]]; then echo "kept $TMP"; else
    mkdir -p "$RESULTS"; cp "$TMP"/*.log "$RESULTS"/ 2>/dev/null || true; rm -rf "$TMP"; fi
}
trap cleanup EXIT

export CONF_TMP="$TMP"
export CONF_MOCK_URL="http://127.0.0.1:$MOCK_PORT"
# stllm requires a master key of >= 16 chars, so LiteLLM's customary "sk-1234" cannot be used verbatim.
export CONF_MASTER_KEY="${CONF_MASTER_KEY:-sk-1234-stllm-conformance}"
export CONF_SECRET_KEY="conformance-secret-key-0123456789"
# Provider credentials/endpoints as the gateway process sees them: synthetic keys, mock endpoints.
# Tests register models such as openai/gpt-5.5 with api_key "os.environ/OPENAI_API_KEY" and no api_base;
# these make every such deployment land on the mock instead of a real provider.
PROVIDER_ENV=(
  OPENAI_API_KEY=mock-openai-key OPENAI_API_BASE="$CONF_MOCK_URL/v1"
  ANTHROPIC_API_KEY=mock-anthropic-key ANTHROPIC_API_BASE="$CONF_MOCK_URL"
  GEMINI_API_KEY=mock-gemini-key GEMINI_API_BASE="$CONF_MOCK_URL/v1"
)

echo "== start mock upstream :$MOCK_PORT and stllm :$PORT (tmp $TMP)"
# 5 ms floor: a loopback mock otherwise answers faster than the 1 ms deadlines some tests rely on being missed.
MOCKLLM_MIN_LATENCY=5ms "$REPO/bin/mockllm" -addr "127.0.0.1:$MOCK_PORT" >"$TMP/mockllm.log" 2>&1 &
MOCK_PID=$!
# stllm cannot substitute env vars into numeric YAML fields, so a non-default port is patched into a copy.
sed "s/^  port: 4000.*/  port: $PORT/" "$HERE/config.yaml" >"$TMP/config.yaml"
env "${PROVIDER_ENV[@]}" "$REPO/bin/stllm" --config "$TMP/config.yaml" >"$TMP/stllm.log" 2>&1 &
GW_PID=$!
for i in $(seq 1 100); do
  if curl -fsS "http://127.0.0.1:$PORT/health/readiness" >/dev/null 2>&1; then break; fi
  kill -0 "$GW_PID" 2>/dev/null || { cat "$TMP/stllm.log" >&2; die "stllm exited during startup"; }
  sleep 0.1
  [[ $i == 100 ]] && die "stllm did not become ready"
done

# Selection: suites (paths relative to tests/e2e) and per-case deselections with reasons.
SELECT=(); while IFS= read -r line; do
  line="${line%%#*}"; line="$(echo "$line" | xargs)"; [[ -n "$line" ]] && SELECT+=("$line")
done <"$HERE/selected.txt"
# CONF_ONLY="management other/test_health_lifecycle_e2e.py" narrows a run to some paths (debugging aid).
if [[ -n "${CONF_ONLY:-}" ]]; then read -r -a SELECT <<<"$CONF_ONLY"; fi
DESELECT=(); while IFS= read -r line; do
  [[ "$line" =~ ^[[:space:]]*(#|$) ]] && continue
  node="${line%%|*}"; node="${node%"${node##*[![:space:]]}"}"   # node id = first field, trailing blanks trimmed
  [[ -n "$node" ]] && DESELECT+=(--deselect "$node")
done <"$HERE/deselected.txt"

mkdir -p "$RESULTS"; rm -f "$RESULTS/junit.xml"
echo "== pytest (${#SELECT[@]} selected paths, $(( ${#DESELECT[@]} / 2 )) deselected cases)"
set +e
(
  cd "$LITELLM_SRC/tests/e2e"
  env -u DATABASE_URL -u REDIS_HOST \
    PYTHONDONTWRITEBYTECODE=1 \
    LITELLM_PROXY_URL="http://127.0.0.1:$PORT" LITELLM_MASTER_KEY="$CONF_MASTER_KEY" \
    "${PROVIDER_ENV[@]}" \
    E2E_FIXTURE_MODE=live E2E_PROPAGATION_TIMEOUT="${E2E_PROPAGATION_TIMEOUT:-0}" \
    E2E_POLL_TIMEOUT="${E2E_POLL_TIMEOUT:-30}" E2E_POLL_INTERVAL="${E2E_POLL_INTERVAL:-0.5}" \
    E2E_REQUEST_TIMEOUT="${E2E_REQUEST_TIMEOUT:-20}" \
    "$VENV/bin/python" -m pytest "${SELECT[@]}" ${DESELECT[@]+"${DESELECT[@]}"} \
      -p no:cacheprovider --reruns 0 --timeout "${CONF_TEST_TIMEOUT:-180}" -q -o junit_family=xunit1 \
      --junitxml "$RESULTS/junit.xml" ${EXTRA[@]+"${EXTRA[@]}"}
)
RC=$?
set -e
echo "== summary"
[[ -f "$RESULTS/junit.xml" ]] || die "pytest produced no JUnit report (rc=$RC)"
"$VENV/bin/python" "$HERE/summarize.py" "$RESULTS/junit.xml" "$HERE/deselected.txt" | tee "$RESULTS/summary.md"
exit $RC
