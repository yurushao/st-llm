#!/usr/bin/env bash
# LiteLLM conformance run for stllm. See README.md.
#   conformance/run.sh                 # run every selected suite
#   conformance/run.sh -- -k budget    # extra pytest args after --
# Env: LITELLM_SRC (LiteLLM checkout), CONF_ONLY (subset of paths), CONF_PORT / CONF_MOCK_PORT (default 4000 / 4010),
#      CONF_RESULTS (output dir), CONF_TEST_TIMEOUT (per-test seconds), CONF_KEEP_TMP=1 (keep temp dir with DB + logs)
#      CONF_REDIS=1 (opt-in Redis mode, see below), CONF_REDIS_PORT (default: a free port), CONF_REDIS_SERVER (binary),
#      CONF_RATE_LIMIT_ALGORITHM (sliding|fixed: written into the run's config copy; default: whatever config.yaml says)
#      CONF_PHASES (space separated, default "main fixed-window"; see "Phases" below)
#
# Phases. A run has up to two phases, each with its own gateway process, its own database and its own report:
#   main          the selected suites against the stack described by config.yaml (sliding-window rate limiter,
#                 E2E_POLL_TIMEOUT lowered to 30 s for speed). This is the phase every number in README.md's suite
#                 table refers to; results/junit.xml and the first section of results/summary.md.
#   fixed-window  ONE case, quota_management/ratelimit/test_rate_limit_e2e.py::…::test_rpm_limit_resets_after_window,
#                 against a second gateway started from the same config copy with rate_limit.algorithm: fixed
#                 (LiteLLM's window semantics, an stllm option) and with the upstream harness's own default
#                 E2E_POLL_TIMEOUT (120 s; the case polls for a 60 s window to reopen, which a 30 s timeout cannot
#                 observe on any proxy). results/junit-fixed-window.xml and a separate, labelled section of
#                 results/summary.md. It takes about 65 s. The case ALSO stays in the main phase, where it fails:
#                 the two results are reported side by side and never merged. Skipped (and said so) when CONF_ONLY
#                 narrows the run to paths that do not contain the case. Extra pytest args (after --) apply to
#                 the main phase only.
#
# Redis mode (CONF_REDIS=1): starts a throw-away redis-server on 127.0.0.1 (no persistence, data dir inside the
# run's temp dir), points the gateway's rate limiter and response cache at it (general.redis_url,
# rate_limit.backend: redis, cache.backend: redis, patched into the run's copy of config.yaml), tells the tests
# where it is (REDIS_HOST / REDIS_PORT / REDIS_SSL=false / REDIS_CLUSTER=false), and changes the selection:
#   - deselected.txt lines of category "out-of-scope:needs-redis" are NOT deselected (they run);
#   - deselected-redis.txt (same format, optional) lists cases that are deselected in Redis mode only.
# The redis-server is stopped on exit; a Redis this script did not start is never touched.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/.." && pwd)"
LITELLM_SRC="${LITELLM_SRC:-/private/tmp/claude-501/s/356600940506/scratchpad/litellm-src}"
PORT="${CONF_PORT:-4000}"   # 4000 is LiteLLM's default proxy port (and the e2e harness default)
MOCK_PORT="${CONF_MOCK_PORT:-4010}"
RESULTS="${CONF_RESULTS:-$HERE/results}"
VENV="$HERE/.venv"

REDIS_MODE="${CONF_REDIS:-0}"
RL_ALGORITHM="${CONF_RATE_LIMIT_ALGORITHM:-}"
PHASES="${CONF_PHASES:-main fixed-window}"
PHASE_MAIN=0; PHASE_FIXED=0
for ph in $PHASES; do
  case "$ph" in
    main) PHASE_MAIN=1 ;;
    fixed-window) PHASE_FIXED=1 ;;
    *) echo "conformance: CONF_PHASES knows 'main' and 'fixed-window' (got '$ph')" >&2; exit 2 ;;
  esac
done
[[ "$PHASE_MAIN" == 1 || "$PHASE_FIXED" == 1 ]] || { echo "conformance: CONF_PHASES selects no phase" >&2; exit 2; }
FIXED_CASE="quota_management/ratelimit/test_rate_limit_e2e.py::TestKeyRateLimits::test_rpm_limit_resets_after_window"

EXTRA=()
if [[ "${1:-}" == "--" ]]; then shift; EXTRA=("$@"); fi

die() { echo "conformance: $*" >&2; exit 2; }

[[ -d "$LITELLM_SRC/tests/e2e" ]] || die "LITELLM_SRC=$LITELLM_SRC has no tests/e2e (set LITELLM_SRC to a LiteLLM checkout)"

case "$REDIS_MODE" in 0|1) ;; *) die "CONF_REDIS must be 0 or 1 (got '$REDIS_MODE')" ;; esac
case "$RL_ALGORITHM" in ""|sliding|fixed) ;; *) die "CONF_RATE_LIMIT_ALGORITHM must be sliding or fixed (got '$RL_ALGORITHM')" ;; esac

REDIS_BIN=""
if [[ "$REDIS_MODE" == 1 ]]; then
  for cand in "${CONF_REDIS_SERVER:-}" "$(command -v redis-server 2>/dev/null || true)" \
              /opt/homebrew/bin/redis-server /usr/local/bin/redis-server /usr/bin/redis-server; do
    if [[ -n "$cand" && -x "$cand" ]]; then REDIS_BIN="$cand"; break; fi
  done
  [[ -n "$REDIS_BIN" ]] || die "CONF_REDIS=1 needs a redis-server binary (PATH, /opt/homebrew/bin, or CONF_REDIS_SERVER)"
fi

port_busy() { lsof -nP -iTCP:"$1" -sTCP:LISTEN >/dev/null 2>&1; }
PORTS_TO_CHECK=("$PORT" "$MOCK_PORT")
if [[ "$REDIS_MODE" == 1 && -n "${CONF_REDIS_PORT:-}" ]]; then PORTS_TO_CHECK+=("$CONF_REDIS_PORT"); fi
for p in "${PORTS_TO_CHECK[@]}"; do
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
MOCK_PID=""; GW_PID=""; REDIS_PID=""
cleanup() {
  [[ -n "$GW_PID" ]] && kill "$GW_PID" 2>/dev/null || true
  [[ -n "$MOCK_PID" ]] && kill "$MOCK_PID" 2>/dev/null || true
  # Only the redis-server this run started (by pid), and only after the gateway that uses it.
  [[ -n "$REDIS_PID" ]] && kill "$REDIS_PID" 2>/dev/null || true
  wait 2>/dev/null || true
  if [[ "${CONF_KEEP_TMP:-}" == "1" ]]; then echo "kept $TMP"; else
    mkdir -p "$RESULTS"; cp "$TMP"/*.log "$RESULTS"/ 2>/dev/null || true; rm -rf "$TMP"; fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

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
  # Bedrock guardrails (guardrails/test_bedrock_guardrail_e2e.py, test_streaming_guardrail_e2e.py): the gateway signs
  # ApplyGuardrail with these credentials and sends it to the mock's fake of that API, which verifies the SigV4
  # signature (the secret is the one the fake derives for this access key id) and blocks the words the cases use.
  # The two BEDROCK_GUARDRAIL_* variables are read by the cases themselves.
  AWS_ACCESS_KEY_ID=AKIAMOCKCONFORMANCE AWS_SECRET_ACCESS_KEY="mock-secret/AKIAMOCKCONFORMANCE/wJalrXUtnFEMI"
  AWS_REGION=us-east-1 AWS_BEDROCK_RUNTIME_ENDPOINT="$CONF_MOCK_URL"
  BEDROCK_GUARDRAIL_IDENTIFIER=mockguardrail1 BEDROCK_GUARDRAIL_VERSION=1
)

echo "== start mock upstream :$MOCK_PORT and stllm :$PORT (tmp $TMP)"
# 5 ms floor: a loopback mock otherwise answers faster than the 1 ms deadlines some tests rely on being missed.
MOCKLLM_MIN_LATENCY=5ms "$REPO/bin/mockllm" -addr "127.0.0.1:$MOCK_PORT" >"$TMP/mockllm.log" 2>&1 &
MOCK_PID=$!
# stllm cannot substitute env vars into numeric YAML fields, so a non-default port is patched into a copy.
sed "s/^  port: 4000.*/  port: $PORT/" "$HERE/config.yaml" >"$TMP/config.yaml"

REDIS_ENV=()
if [[ "$REDIS_MODE" == 1 ]]; then
  REDIS_PORT_NUM="${CONF_REDIS_PORT:-}"
  if [[ -z "$REDIS_PORT_NUM" ]]; then
    REDIS_PORT_NUM="$("$VENV/bin/python" -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')"
  fi
  [[ "$REDIS_PORT_NUM" =~ ^[0-9]+$ ]] || die "invalid Redis port '$REDIS_PORT_NUM'"
  if port_busy "$REDIS_PORT_NUM"; then
    lsof -nP -iTCP:"$REDIS_PORT_NUM" -sTCP:LISTEN >&2 || true
    die "Redis port $REDIS_PORT_NUM is already in use by the process above; refusing to use or kill it."
  fi
  echo "== start redis-server :$REDIS_PORT_NUM ($REDIS_BIN)"
  mkdir -p "$TMP/redis"
  "$REDIS_BIN" --port "$REDIS_PORT_NUM" --bind 127.0.0.1 --protected-mode yes --dir "$TMP/redis" \
    --save "" --appendonly no --daemonize no >"$TMP/redis.log" 2>&1 &
  REDIS_PID=$!
  redis_ping() {  # speaks RESP directly: redis-cli may not be installed
    local reply=""
    exec 3<>"/dev/tcp/127.0.0.1/$REDIS_PORT_NUM" || return 1
    printf 'PING\r\n' >&3
    IFS= read -r -t 1 reply <&3 || true
    exec 3<&- 3>&-
    [[ "$reply" == "+PONG"* ]]
  }
  for i in $(seq 1 50); do
    # If our child died (for instance it lost a race for the port), whatever answers on that port is not ours.
    kill -0 "$REDIS_PID" 2>/dev/null || { cat "$TMP/redis.log" >&2; REDIS_PID=""; die "redis-server exited during startup"; }
    if (redis_ping) 2>/dev/null; then break; fi   # subshell: a refused connection must not end the script
    sleep 0.1
    [[ $i == 50 ]] && die "redis-server did not become ready"
  done
  # Backends are switched in the run's copy only; config.yaml keeps the default (memory) stack.
  awk -v url="redis://127.0.0.1:$REDIS_PORT_NUM/0" '
    /^[^[:space:]#]/ { section = $1 }
    section == "general:" && /^general:/ { print; print "  redis_url: " url; next }
    (section == "cache:" || section == "rate_limit:") && /^  backend: memory[[:space:]]*$/ { print "  backend: redis"; next }
    { print }
  ' "$TMP/config.yaml" >"$TMP/config.yaml.redis" && mv "$TMP/config.yaml.redis" "$TMP/config.yaml"
  [[ "$(grep -c '^  backend: redis$' "$TMP/config.yaml")" == 2 && "$(grep -c '^  redis_url: ' "$TMP/config.yaml")" == 1 ]] \
    || die "could not switch the config copy to the Redis backends (config.yaml layout changed?)"
  REDIS_ENV=(REDIS_HOST=127.0.0.1 REDIS_PORT="$REDIS_PORT_NUM" REDIS_URL="redis://127.0.0.1:$REDIS_PORT_NUM/0"
             REDIS_SSL=false REDIS_CLUSTER=false)
fi
if [[ -n "$RL_ALGORITHM" ]]; then
  awk -v alg="$RL_ALGORITHM" '
    /^[^[:space:]#]/ { section = $1 }
    section == "rate_limit:" && /^  algorithm:/ { next }
    { print }
    /^rate_limit:/ { print "  algorithm: " alg }
  ' "$TMP/config.yaml" >"$TMP/config.yaml.alg" && mv "$TMP/config.yaml.alg" "$TMP/config.yaml"
  [[ "$(grep -c "^  algorithm: $RL_ALGORITHM\$" "$TMP/config.yaml")" == 1 ]] \
    || die "could not set rate_limit.algorithm in the config copy (config.yaml layout changed?)"
fi
# start_gateway <config> <log> [<data dir exported as CONF_TMP>]: starts stllm and waits until it is ready.
start_gateway() {
  local cfg="$1" log="$2" data="${3:-$TMP}"
  CONF_TMP="$data" env "${PROVIDER_ENV[@]}" "$REPO/bin/stllm" --config "$cfg" >"$log" 2>&1 &
  GW_PID=$!
  for i in $(seq 1 100); do
    if curl -fsS "http://127.0.0.1:$PORT/health/readiness" >/dev/null 2>&1; then return 0; fi
    kill -0 "$GW_PID" 2>/dev/null || { cat "$log" >&2; GW_PID=""; die "stllm exited during startup"; }
    sleep 0.1
  done
  die "stllm did not become ready"
}
# stop_gateway: stops the gateway this script started (graceful: SIGTERM, then waits for the process).
stop_gateway() {
  [[ -n "$GW_PID" ]] || return 0
  kill "$GW_PID" 2>/dev/null || true
  wait "$GW_PID" 2>/dev/null || true
  GW_PID=""
  for i in $(seq 1 50); do port_busy "$PORT" || return 0; sleep 0.1; done
  die "port $PORT did not become free after the gateway stopped"
}
# run_pytest <junit file> <E2E_POLL_TIMEOUT, "" = the upstream harness default> <pytest args...>
run_pytest() {
  local junit="$1" poll="$2"; shift 2
  local poll_env=()
  if [[ -n "$poll" ]]; then poll_env=(E2E_POLL_TIMEOUT="$poll"); fi
  (
    cd "$LITELLM_SRC/tests/e2e"
    # Redis variables of the caller's shell never leak in: the tests see the run's own Redis or none.
    env -u DATABASE_URL -u REDIS_HOST -u REDIS_PORT -u REDIS_URL -u REDIS_PASSWORD -u REDIS_SSL -u REDIS_CLUSTER \
      -u E2E_POLL_TIMEOUT \
      ${REDIS_ENV[@]+"${REDIS_ENV[@]}"} \
      PYTHONDONTWRITEBYTECODE=1 \
      LITELLM_PROXY_URL="http://127.0.0.1:$PORT" LITELLM_MASTER_KEY="$CONF_MASTER_KEY" \
      "${PROVIDER_ENV[@]}" \
      E2E_FIXTURE_MODE=live E2E_PROPAGATION_TIMEOUT="${E2E_PROPAGATION_TIMEOUT:-0}" \
      ${poll_env[@]+"${poll_env[@]}"} E2E_POLL_INTERVAL="${E2E_POLL_INTERVAL:-0.5}" \
      E2E_REQUEST_TIMEOUT="${E2E_REQUEST_TIMEOUT:-20}" \
      "$VENV/bin/python" -m pytest "$@" \
        -p no:cacheprovider --reruns 0 --timeout "${CONF_TEST_TIMEOUT:-180}" -q -o junit_family=xunit1 \
        --junitxml "$junit"
  )
}
MAIN_POLL_TIMEOUT="${E2E_POLL_TIMEOUT:-30}"

# Selection: suites (paths relative to tests/e2e) and per-case deselections with reasons.
SELECT=(); while IFS= read -r line; do
  line="${line%%#*}"; line="$(echo "$line" | xargs)"; [[ -n "$line" ]] && SELECT+=("$line")
done <"$HERE/selected.txt"
# CONF_ONLY="management other/test_health_lifecycle_e2e.py" narrows a run to some paths (debugging aid).
if [[ -n "${CONF_ONLY:-}" ]]; then read -r -a SELECT <<<"$CONF_ONLY"; fi
# The deselection that is in effect for this mode is written out, so the summary counts exactly what was applied.
EFFECTIVE="$TMP/deselected.effective.txt"
if [[ "$REDIS_MODE" == 1 ]]; then
  awk -F'|' '
    /^[[:space:]]*(#|$)/ { print; next }
    { cat = $2; gsub(/^[[:space:]]+|[[:space:]]+$/, "", cat); if (cat != "out-of-scope:needs-redis") print }
  ' "$HERE/deselected.txt" >"$EFFECTIVE"
  [[ -f "$HERE/deselected-redis.txt" ]] && cat "$HERE/deselected-redis.txt" >>"$EFFECTIVE"
else
  cp "$HERE/deselected.txt" "$EFFECTIVE"
fi
DESELECT=(); while IFS= read -r line; do
  [[ "$line" =~ ^[[:space:]]*(#|$) ]] && continue
  node="${line%%|*}"; node="${node%"${node##*[![:space:]]}"}"   # node id = first field, trailing blanks trimmed
  [[ -n "$node" ]] && DESELECT+=(--deselect "$node")
done <"$EFFECTIVE"

mkdir -p "$RESULTS"; rm -f "$RESULTS/junit.xml" "$RESULTS/junit-fixed-window.xml" "$RESULTS/summary.md"
MODE_LABEL="default (memory backends, no Redis)"
[[ "$REDIS_MODE" == 1 ]] && MODE_LABEL="CONF_REDIS=1 (rate limiter and response cache on Redis)"
BASE_LABEL="$MODE_LABEL"
[[ -n "$RL_ALGORITHM" ]] && MODE_LABEL="$MODE_LABEL, rate_limit.algorithm=$RL_ALGORITHM"
RC=0
if [[ "$PHASE_MAIN" == 1 ]]; then
  start_gateway "$TMP/config.yaml" "$TMP/stllm.log"
  echo "== phase main: pytest (${#SELECT[@]} selected paths, $(( ${#DESELECT[@]} / 2 )) deselected cases; mode: $MODE_LABEL)"
  set +e
  run_pytest "$RESULTS/junit.xml" "$MAIN_POLL_TIMEOUT" "${SELECT[@]}" ${DESELECT[@]+"${DESELECT[@]}"} ${EXTRA[@]+"${EXTRA[@]}"}
  RC=$?
  set -e
fi
# Evidence that the gateway really ran on this Redis (and was not silently on its fail-open memory fallback): the
# commands redis-server served, read before it is stopped. EVALSHA/EVAL are the rate limiter, GET/SET the cache.
REDIS_NOTE=""
if [[ "$REDIS_MODE" == 1 ]]; then
  REDIS_NOTE="$("$VENV/bin/python" - "$REDIS_PORT_NUM" <<'PY' || true
import re, socket, sys
try:
    with socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=3) as s:
        s.sendall(b"INFO commandstats\r\n")
        buf = b""
        while True:
            head = re.match(rb"\$(\d+)\r\n", buf)
            if head and len(buf) >= head.end() + int(head.group(1)) + 2:
                break
            chunk = s.recv(65536)
            if not chunk:
                break
            buf += chunk
    calls = dict(re.findall(r"cmdstat_(\w+):calls=(\d+)", buf.decode("utf-8", "replace")))
    shown = ", ".join(f"{name.upper()} {calls.get(name, '0')}" for name in ("evalsha", "eval", "get", "set"))
    print(f"Redis commands served to the gateway during the run: {shown}.")
except OSError as exc:
    print(f"Redis command statistics unavailable ({exc}): the redis-server of this run was not reachable at the end.")
PY
)"
fi
if [[ "$PHASE_MAIN" == 1 ]]; then
  echo "== summary (phase main)"
  [[ -f "$RESULTS/junit.xml" ]] || die "pytest produced no JUnit report (rc=$RC)"
  {
    echo "## Phase main"
    echo
    "$VENV/bin/python" "$HERE/summarize.py" "$RESULTS/junit.xml" "$EFFECTIVE" "$MODE_LABEL, E2E_POLL_TIMEOUT=$MAIN_POLL_TIMEOUT"
    [[ -z "$REDIS_NOTE" ]] || printf '\n%s\n' "$REDIS_NOTE"
  } | tee "$RESULTS/summary.md"
fi

# ---- phase fixed-window: one case, a second gateway in fixed-window mode, the upstream default poll timeout ----
RC2=0
if [[ "$PHASE_FIXED" == 1 ]]; then
  in_scope=0
  for sel in "${SELECT[@]}"; do
    sel="${sel%/}"
    if [[ "$FIXED_CASE" == "$sel" || "$FIXED_CASE" == "$sel"/* || "$FIXED_CASE" == "$sel"::* ]]; then in_scope=1; fi
  done
  if [[ "$in_scope" == 0 ]]; then
    echo "== phase fixed-window: skipped (the selected paths do not contain $FIXED_CASE)"
    printf '\n## Phase fixed-window\n\nNot run: the selected paths do not contain `%s`.\n' "$FIXED_CASE" >>"$RESULTS/summary.md"
  else
    stop_gateway
    mkdir -p "$TMP/fixed-window"
    awk '
      /^[^[:space:]#]/ { section = $1 }
      section == "rate_limit:" && /^  algorithm:/ { next }
      { print }
      /^rate_limit:/ { print "  algorithm: fixed" }
    ' "$TMP/config.yaml" >"$TMP/config.fixed-window.yaml"
    [[ "$(grep -c '^  algorithm: fixed$' "$TMP/config.fixed-window.yaml")" == 1 ]] \
      || die "could not set rate_limit.algorithm: fixed in the phase's config copy (config.yaml layout changed?)"
    start_gateway "$TMP/config.fixed-window.yaml" "$TMP/stllm-fixed-window.log" "$TMP/fixed-window"
    FIXED_LABEL="$BASE_LABEL, rate_limit.algorithm=fixed, E2E_POLL_TIMEOUT=upstream default (120 s), separate gateway process and database"
    echo "== phase fixed-window: pytest $FIXED_CASE (mode: $FIXED_LABEL)"
    set +e
    run_pytest "$RESULTS/junit-fixed-window.xml" "" "$FIXED_CASE"
    RC2=$?
    set -e
    [[ -f "$RESULTS/junit-fixed-window.xml" ]] || die "phase fixed-window produced no JUnit report (rc=$RC2)"
    # The phase exists for exactly one case: a run that collected nothing (the case was renamed upstream) is a failure.
    grep -q '<testcase ' "$RESULTS/junit-fixed-window.xml" || { RC2=1; echo "conformance: phase fixed-window collected no test ($FIXED_CASE not found)" >&2; }
    : >"$TMP/deselected.none.txt"
    {
      printf '\n## Phase fixed-window\n\n'
      echo "One case, run separately from the main phase and not counted in its totals: \`$FIXED_CASE\`."
      echo
      "$VENV/bin/python" "$HERE/summarize.py" "$RESULTS/junit-fixed-window.xml" "$TMP/deselected.none.txt" "$FIXED_LABEL"
    } | tee -a "$RESULTS/summary.md"
  fi
fi
[[ "$RC" != 0 ]] && exit "$RC"
exit "$RC2"
