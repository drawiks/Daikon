#!/usr/bin/env bash
# Throughput comparison: Daikon vs Valkey on the SAME machine, same workload.
# Ratios are robust to runner noise; absolute numbers are not (see nightly
# runs for stable medians).
#
# Usage: scripts/bench-suite.sh [--bin PATH] [--json FILE] [--summary FILE]
#        [--iterations N] [--pipelined]
# Env: BENCH_N (requests per test, default 200000),
#      BENCH_C (connections, default 20),
#      BENCH_PORT_BASE (default 16700).
#
# Emits: markdown table to --summary (and stdout), JSON records to --json.
set -uo pipefail

BIN="target/release/daikon-server"
JSON=""; SUMMARY=""; ITERATIONS=1; PIPELINED=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --bin) BIN="$2"; shift 2 ;;
    --json) JSON="$2"; shift 2 ;;
    --summary) SUMMARY="$2"; shift 2 ;;
    --iterations) ITERATIONS="$2"; shift 2 ;;
    --pipelined) PIPELINED=1; shift ;;
    *) echo "unknown flag: $1" >&2; exit 1 ;;
  esac
done

N="${BENCH_N:-200000}"
C="${BENCH_C:-20}"
BASE="${BENCH_PORT_BASE:-16700}"
VK_PORT=$((BASE)); DK_PORT=$((BASE + 1))
WORK="$(mktemp -d)"
DK_PID=""; VK_PID=""
cleanup() {
  [[ -n "$DK_PID" ]] && kill "$DK_PID" 2>/dev/null
  [[ -n "$VK_PID" ]] && kill "$VK_PID" 2>/dev/null
  rm -rf "$WORK"
}
trap cleanup EXIT

wait_port() {
  for _ in $(seq 1 100); do
    (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null && return 0
    sleep 0.1
  done
  echo "server on port $1 did not start" >&2; exit 1
}

mkdir -p "$WORK/dk" "$WORK/vk"
valkey-server --port "$VK_PORT" --daemonize no --save '' --appendonly no \
  --logfile "$WORK/vk.log" --dir "$WORK/vk" &
VK_PID=$!
"$BIN" --port "$DK_PORT" --dir "$WORK/dk" --save "" --log-level error &
DK_PID=$!
wait_port "$VK_PORT"; wait_port "$DK_PORT"

# Warm both servers so JIT-free allocators, page caches and the cron task
# reach steady state before measurement.
valkey-benchmark -p "$VK_PORT" -n 50000 -c "$C" -t ping -q >/dev/null 2>&1
valkey-benchmark -p "$DK_PORT" -n 50000 -c "$C" -t ping -q >/dev/null 2>&1

# csv line: "TEST","rps","avg","min","p50","p95","p99","max"
# Rows can carry suffixes ("LRANGE_100 (first 100 elements)") — prefix match.
csv_field() {
  awk -F, -v t="\"$1" -v f="$2" 'index($1, t)==1{gsub(/"/,""); print $f; exit}' "$3"
}

run_suite() {  # $1 = port, $2 = outfile; uses $TESTS for the -t list
  local extra=()
  [[ -n "$PIPELINED" ]] && extra=(-P 16)
  valkey-benchmark -p "$1" -n "$N" -c "$C" "${extra[@]}" \
    -t "${TESTS//,/,}" \
    --csv > "$2" 2>/dev/null
}

# Pipelined mode: a shorter, throughput-focused subset.
if [[ -n "$PIPELINED" ]]; then
  TESTS="set,get"
else
  TESTS="set,get,incr,lpush,rpop,hset,sadd,zadd,lrange_100"
fi

# Collect per-iteration CSVs, keep the BEST rps per test per server
# (best-of-N kills outlier iterations from noisy runners).
declare -A DK_BEST VK_BEST DK_P99 VK_P99
for ((it = 1; it <= ITERATIONS; it++)); do
  run_suite "$VK_PORT" "$WORK/vk-$it.csv"
  run_suite "$DK_PORT" "$WORK/dk-$it.csv"
done

for t in ${TESTS//,/ }; do
  for ((it = 1; it <= ITERATIONS; it++)); do
    v=$(csv_field "$(echo "$t" | tr 'a-z' 'A-Z')" 2 "$WORK/vk-$it.csv")
    d=$(csv_field "$(echo "$t" | tr 'a-z' 'A-Z')" 2 "$WORK/dk-$it.csv")
    vp=$(csv_field "$(echo "$t" | tr 'a-z' 'A-Z')" 7 "$WORK/vk-$it.csv")
    dp=$(csv_field "$(echo "$t" | tr 'a-z' 'A-Z')" 7 "$WORK/dk-$it.csv")
    [[ -z "${DK_BEST[$t]:-}" || $(awk -v a="$d" -v b="${DK_BEST[$t]}" 'BEGIN{print (a>b)?1:0}') -eq 1 ]] && DK_BEST[$t]=$d
    [[ -z "${VK_BEST[$t]:-}" || $(awk -v a="$v" -v b="${VK_BEST[$t]}" 'BEGIN{print (a>b)?1:0}') -eq 1 ]] && VK_BEST[$t]=$v
    [[ -z "${DK_P99[$t]:-}" ]] && DK_P99[$t]=$dp
    [[ -z "${VK_P99[$t]:-}" ]] && VK_P99[$t]=$vp
  done
done

TABLE=""
TABLE+="| Command | Daikon rps | Valkey rps | Ratio | Daikon p99 ms | Valkey p99 ms |\n"
TABLE+="|---|---:|---:|---:|---:|---:|\n"
[[ -n "$JSON" ]] && echo "[" > "$JSON"
first_json=1
for t in ${TESTS//,/ }; do
  d="${DK_BEST[$t]}"; v="${VK_BEST[$t]}"
  dp="${DK_P99[$t]}"; vp="${VK_P99[$t]}"
  ratio=$(awk -v a="$d" -v b="$v" 'BEGIN{if(b>0) printf "%.2f", a/b; else print "?"}')
  TABLE+="| $t | $d | $v | ${ratio}x | $dp | $vp |\n"
  if [[ -n "$JSON" ]]; then
    [[ $first_json -eq 0 ]] && echo "," >> "$JSON"
    first_json=0
    printf '{"command":"%s","daikon_rps":%s,"valkey_rps":%s,"ratio":%s,"daikon_p99_ms":%s,"valkey_p99_ms":%s}' \
      "$t" "${d:-0}" "${v:-0}" "${ratio:-0}" "${dp:-0}" "${vp:-0}" >> "$JSON"
  fi
done
[[ -n "$JSON" ]] && echo "]" >> "$JSON"

[[ -n "$PIPELINED" ]] && MODE="(pipelined, P=16)" || MODE="(no pipeline)"
HEADER="## Throughput: Daikon vs Valkey ${MODE}\n\n${N} reqs/test, ${C} conns, best of ${ITERATIONS} iteration(s), release build\n\n"

printf "$HEADER$TABLE"
[[ -n "$SUMMARY" ]] && printf "$HEADER$TABLE" >> "$SUMMARY"
