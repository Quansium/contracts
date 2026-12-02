#!/usr/bin/env bash
# Brings a local Nitro development node to the ArbOS version used by Elysium.
set -euo pipefail

endpoint="${ENDPOINT:-http://127.0.0.1:8547}"
: "${BENCH_KEY:?set BENCH_KEY to the key of the development account}"

send() {
  cast send "$@" --private-key "$BENCH_KEY" --rpc-url "$endpoint" >/dev/null
}

send 0x00000000000000000000000000000000000000FF 'becomeChainOwner()'
send 0x0000000000000000000000000000000000000070 'scheduleArbOSUpgrade(uint64,uint64)' 61 0
send 0x0000000000000000000000000000000000000070 'setL1PricePerUnit(uint256)' 0

version="$(cast call 0x0000000000000000000000000000000000000064 'arbOSVersion()(uint256)' --rpc-url "$endpoint")"
echo "ArbOS $((version - 55))"
