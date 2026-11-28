#!/usr/bin/env bash
# Byte-exact reply comparison against Valkey for a curated corpus of
# Redis-compatible commands. Daikon-specific commands (VADD, TS.*, JSON.*,
# INDEX.*, MEMORY, MODULE, BACKUP) are covered by integration tests — the
# corpus only contains commands both servers implement.
#
# Usage: scripts/differential.sh <daikon_port> <valkey_port> [summary_file]
# Exit 0 = corpus fully matched.
set -uo pipefail

DK="${1:?daikon port}"
VK="${2:?valkey port}"
SUMMARY="${3:-}"
CORPUS="$(cd "$(dirname "$0")" && pwd)/diff-corpus.txt"

pass=0
fail=0
report=""

while IFS= read -r line || [[ -n "$line" ]]; do
  [[ -z "${line//[[:space:]]/}" || "$line" == \#* ]] && continue
  eval "args=($line)"
  a=$(valkey-cli --no-auth-warning -p "$DK" "${args[@]}" 2>&1)
  b=$(valkey-cli --no-auth-warning -p "$VK" "${args[@]}" 2>&1)
  if [[ "$a" == "$b" ]]; then
    pass=$((pass + 1))
  else
    fail=$((fail + 1))
    report+="MISMATCH: $line"
    report+=$'\n  daikon: '"$(echo "$a" | head -4 | sed 's/^/    /' | tr '\n' '|')"
    report+=$'\n  valkey: '"$(echo "$b" | head -4 | sed 's/^/    /' | tr '\n' '|')"
    report+=$'\n'
  fi
done < "$CORPUS"

out="## Differential vs Valkey: $pass match, $fail mismatch"$'\n'
[[ -n "$report" ]] && out+=$'\n```text'$'\n'"$report"$'```'$'\n'
echo "$out"
[[ -n "$SUMMARY" ]] && echo "$out" >> "$SUMMARY"
[[ $fail -eq 0 ]]
