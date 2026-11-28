#!/usr/bin/env bash
# Memory comparison: Daikon vs Valkey (Redis-compatible reference).
#
# Measures real RSS per key for the same dataset, plus the server's own
# memory model (Daikon: used_bytes / Valkey: used_memory). Same load,
# same order of magnitude, fresh processes.
#
# Usage: bench/memory-compare.sh [scenario]
#   scenarios: strings | strings100 | hashes | lists | sets | all (default)
#
# Requires: valkey-server, valkey-cli, valkey-benchmark, and a release
# build of daikon-server (cargo build --release --bin daikon-server).
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="${TMPDIR:-/tmp}/daikon-memcmp.$$"
VK_PORT="${VK_PORT:-16600}"
DK_PORT="${DK_PORT:-16601}"
# CI can shrink the datasets via env (defaults: full-size local runs).
N_STRINGS="${N_STRINGS:-1000000}"
N_STRINGS100="${N_STRINGS100:-1000000}"
N_CONTAINERS="${N_CONTAINERS:-100000}"
MEMCMP_SUMMARY="${MEMCMP_SUMMARY:-}"
mkdir -p "$WORK"
cleanup() {
  [[ -n "${VK_PID:-}" ]] && kill "$VK_PID" 2>/dev/null
  [[ -n "${DK_PID:-}" ]] && kill "$DK_PID" 2>/dev/null
  rm -rf "$WORK"
}
trap cleanup EXIT

rss_kb() { awk '/VmRSS/{print $2}' "/proc/$1/status" 2>/dev/null || echo 0; }

start_valkey() {
  valkey-server --port "$VK_PORT" --daemonize no --save '' --appendonly no \
    --logfile "$WORK/valkey.log" --dir "$WORK" &
  VK_PID=$!
  for _ in $(seq 1 50); do
    valkey-cli -p "$VK_PORT" ping >/dev/null 2>&1 && return 0
    sleep 0.1
  done
  echo "valkey failed to start" >&2; exit 1
}

start_daikon() {
  "$DBIN" --port "$DK_PORT" --dir "$WORK" \
    --save "" --log-level error &
  DK_PID=$!
  for _ in $(seq 1 50); do
    (exec 3<>"/dev/tcp/127.0.0.1/$DK_PORT") 2>/dev/null && return 0
    sleep 0.1
  done
  echo "daikon failed to start" >&2; exit 1
}

# $1 = scenario, $2 = server port
load() {
  case "$1" in
    strings)    valkey-benchmark -p "$2" -n "$N_STRINGS" -r "$N_STRINGS" -t set -c 50 -q >/dev/null 2>&1 ;;
    strings100) valkey-benchmark -p "$2" -n "$N_STRINGS100" -r "$N_STRINGS100" -t set -d 100 -c 50 -q >/dev/null 2>&1 ;;
    hashes)     valkey-cli -p "$2" --pipe < "$WORK/hashes.cmds" >/dev/null 2>&1 ;;
    lists)      valkey-cli -p "$2" --pipe < "$WORK/lists.cmds" >/dev/null 2>&1 ;;
    sets)       valkey-cli -p "$2" --pipe < "$WORK/sets.cmds" >/dev/null 2>&1 ;;
  esac
}

# Generate the container command files once (RESP arrays, one per line).
gen_cmds() {
  local f="$1" cmd="$2" fields="$3"
  : > "$f"
  local n="$N_CONTAINERS"
  for ((i = 0; i < n; i++)); do
    if [[ "$cmd" == HSET ]]; then
      printf '*%d\r\n' $((2 + fields * 2)) >> "$f"
      printf '$4\r\nHSET\r\n$8\r\nh:%06d\r\n' "$i" >> "$f"
      for ((fld = 0; fld < fields; fld++)); do
        printf '$3\r\nf%02d\r\n$3\r\nval\r\n' "$fld" >> "$f"
      done
    elif [[ "$cmd" == RPUSH ]]; then
      printf '*%d\r\n' $((2 + fields)) >> "$f"
      printf '$5\r\nRPUSH\r\n$8\r\nl:%06d\r\n' "$i" >> "$f"
      for ((fld = 0; fld < fields; fld++)); do
        printf '$3\r\nval\r\n' >> "$f"
      done
    else
      printf '*%d\r\n' $((2 + fields)) >> "$f"
      printf '$4\r\nSADD\r\n$8\r\ns:%06d\r\n' "$i" >> "$f"
      for ((fld = 0; fld < fields; fld++)); do
        printf '$3\r\nval\r\n' >> "$f"
      done
    fi
  done
}

run_scenario() {
  local sc="$1"
  case "$sc" in
    hashes) gen_cmds "$WORK/hashes.cmds" HSET 10 ;;
    lists)  gen_cmds "$WORK/lists.cmds" RPUSH 10 ;;
    sets)   gen_cmds "$WORK/sets.cmds" SADD 10 ;;
  esac

  start_valkey; local vk_base; vk_base=$(rss_kb "$VK_PID")
  load "$sc" "$VK_PORT"
  local vk_after; vk_after=$(rss_kb "$VK_PID")
  local vk_model vk_keys
  vk_model=$(valkey-cli -p "$VK_PORT" info memory | awk -F: '/^used_memory:/{print $2}' | tr -d '\r')
  vk_keys=$(valkey-cli -p "$VK_PORT" dbsize)
  kill "$VK_PID" 2>/dev/null; wait "$VK_PID" 2>/dev/null; VK_PID=""

  start_daikon; local dk_base; dk_base=$(rss_kb "$DK_PID")
  load "$sc" "$DK_PORT"
  local dk_after; dk_after=$(rss_kb "$DK_PID")
  local dk_model dk_keys
  dk_model=$(valkey-cli -p "$DK_PORT" info memory | awk -F: '/^used_bytes:/{print $2}' | tr -d '\r')
  dk_keys=$(valkey-cli -p "$DK_PORT" dbsize | tr -d '()integer: ')
  kill "$DK_PID" 2>/dev/null; wait "$DK_PID" 2>/dev/null; DK_PID=""

  # Bytes per key from the RSS delta (process baseline excluded).
  local vk_bpk dk_bpk
  vk_bpk=$(awk -v a="$vk_after" -v b="$vk_base" -v k="$vk_keys" 'BEGIN{printf "%.1f", (a-b)*1024/k}')
  dk_bpk=$(awk -v a="$dk_after" -v b="$dk_base" -v k="$dk_keys" 'BEGIN{printf "%.1f", (a-b)*1024/k}')

  printf '%-10s %10s %14s %12s %12s %8s\n' \
    "$sc" "$vk_keys" "$vk_bpk B/key" "$dk_bpk B/key" "${dk_model:-?} B model" \
    "$(awk -v v="$dk_bpk" -v r="$vk_bpk" 'BEGIN{printf "%.2fx", (r>0)?v/r:0}')"
  printf '           valkey: model=%s B/key  rss_delta=%.1f MB | daikon: model=%s B/key  rss_delta=%.1f MB\n' \
    "$(awk -v m="$vk_model" -v k="$vk_keys" 'BEGIN{printf "%.1f", m/k}')" \
    "$(awk -v a="$vk_after" -v b="$vk_base" 'BEGIN{printf "%.1f",(a-b)/1024}')" \
    "$(awk -v m="${dk_model:-0}" -v k="$dk_keys" 'BEGIN{printf "%.1f", m/k}')" \
    "$(awk -v a="$dk_after" -v b="$dk_base" 'BEGIN{printf "%.1f",(a-b)/1024}')"
}

scenarios=("strings" "strings100" "hashes" "lists" "sets")
[[ "${1:-all}" != "all" ]] && scenarios=("$1")

if ! command -v valkey-benchmark >/dev/null; then
  echo "valkey-benchmark not found (install valkey/redis tools)" >&2; exit 1
fi
DBIN="${DAIKON_BIN:-$ROOT/target/release/daikon-server}"
if [[ ! -x "$DBIN" ]]; then
  echo "release binary missing: $DBIN (cargo build --release --bin daikon-server)" >&2
  exit 1
fi

printf '%-10s %10s %14s %12s %12s %8s\n' \
  scenario keys "valkey RSS" "daikon RSS" "daikon model" "ratio" | tee "$WORK/table.txt"
for sc in "${scenarios[@]}"; do run_scenario "$sc" | tee -a "$WORK/table.txt"; done

# Optional CI outputs: a CSV artifact and a job-summary block.
CSV="${MEMCMP_CSV:-}"
[[ -n "$CSV" ]] && cp "$WORK/table.txt" "$CSV"
if [[ -n "$MEMCMP_SUMMARY" ]]; then
  {
    echo "## Memory: RSS per key, Daikon vs Valkey"
    echo
    echo '```text'
    cat "$WORK/table.txt"
    echo '```'
  } >> "$MEMCMP_SUMMARY"
fi
