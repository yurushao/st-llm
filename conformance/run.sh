#!/usr/bin/env bash
# LiteLLM conformance run for stllm. See README.md.
#   conformance/run.sh                 # run every selected suite
#   conformance/run.sh -- -k budget    # extra pytest args after --
# Env: LITELLM_SRC (LiteLLM checkout), CONF_ONLY (subset of paths), CONF_PORT / CONF_MOCK_PORT (default 4000 / 4010),
#      CONF_RESULTS (output dir), CONF_TEST_TIMEOUT (per-test seconds), CONF_KEEP_TMP=1 (keep temp dir with DB + logs)
#      CONF_REDIS=1 (opt-in Redis mode, see below), CONF_REDIS_PORT (default: a free port), CONF_REDIS_SERVER (binary),
#      CONF_RATE_LIMIT_ALGORITHM (sliding|fixed: written into the run's config copy; default: whatever config.yaml says)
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

mkdir -p "$RESULTS"; rm -f "$RESULTS/junit.xml"
MODE_LABEL="default (memory backends, no Redis)"
[[ "$REDIS_MODE" == 1 ]] && MODE_LABEL="CONF_REDIS=1 (rate limiter and response cache on Redis)"
[[ -n "$RL_ALGORITHM" ]] && MODE_LABEL="$MODE_LABEL, rate_limit.algorithm=$RL_ALGORITHM"
echo "== pytest (${#SELECT[@]} selected paths, $(( ${#DESELECT[@]} / 2 )) deselected cases; mode: $MODE_LABEL)"
set +e
(
  cd "$LITELLM_SRC/tests/e2e"
  # Redis variables of the caller's shell never leak in: the tests see the run's own Redis or none.
  env -u DATABASE_URL -u REDIS_HOST -u REDIS_PORT -u REDIS_URL -u REDIS_PASSWORD -u REDIS_SSL -u REDIS_CLUSTER \
    ${REDIS_ENV[@]+"${REDIS_ENV[@]}"} \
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
echo "== summary"
[[ -f "$RESULTS/junit.xml" ]] || die "pytest produced no JUnit report (rc=$RC)"
{
  "$VENV/bin/python" "$HERE/summarize.py" "$RESULTS/junit.xml" "$EFFECTIVE" "$MODE_LABEL"
  [[ -z "$REDIS_NOTE" ]] || printf '\n%s\n' "$REDIS_NOTE"
} | tee "$RESULTS/summary.md"
exit $RC
