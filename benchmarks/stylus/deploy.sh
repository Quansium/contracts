#!/usr/bin/env bash
# Deploys and activates built verifiers on a local Nitro development node.
#
# Requires BENCH_KEY, the key of a funded account on that node.
set -euo pipefail

cd "$(dirname "$0")"
dir="${1:-artifacts}"
endpoint="${ENDPOINT:-http://127.0.0.1:8547}"
: "${BENCH_KEY:?set BENCH_KEY to the key of a funded development account}"

for wasm in "$dir"/*.wasm; do
  name="$(basename "$wasm" .wasm)"
  log="$(NO_COLOR=1 cargo stylus deploy --no-verify --wasm-file "$wasm" \
    --endpoint "$endpoint" --private-key "$BENCH_KEY" 2>&1 | sed 's/\x1b\[[0-9;]*m//g')" || {
    echo "$name failed" >&2
    echo "$log" | tail -3 >&2
    continue
  }
  address="$(grep -iE 'deployed code at address|contract address|deployed at' <<<"$log" \
    | grep -oE '0x[0-9a-fA-F]{40}' | head -1)"
  size="$(grep -oE 'contract size: [^(]*\([0-9]+ bytes\)' <<<"$log" | grep -oE '[0-9]+ bytes' | head -1)"
  echo "$name $address ${size%% *}"
done
