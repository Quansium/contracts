#!/usr/bin/env bash
# Fetches the test library, the test vectors of Core and the code of the EntryPoint, all pinned.
# They are used only by the tests and are not part of the contracts.
set -euo pipefail

cd "$(dirname "$0")/.."

pin() {
  local path="$1" url="$2" commit="$3"
  if [ ! -d "$path/.git" ]; then
    git init --quiet "$path"
    git -C "$path" remote add origin "$url"
  fi
  if ! git -C "$path" cat-file -e "$commit^{commit}" 2>/dev/null; then
    git -C "$path" fetch --quiet --depth 1 origin "$commit"
  fi
  git -C "$path" checkout --quiet --detach "$commit"
  echo "$path $(git -C "$path" rev-parse HEAD)"
}

# forge-std 1.16.2
pin lib/forge-std https://github.com/foundry-rs/forge-std bf647bd6046f2f7da30d0c2bf435e5c76a780c1b
# Core 0.1.0
pin lib/core https://github.com/Quansium/core 49f019e882040e3c1d7ea812dbc5b620e8c8d230
python3 scripts/split_vectors.py lib/core test/vectors/generated
# Code of the EntryPoint 0.9 on Elysium testnet
python3 scripts/fetch_entrypoint.py test/vectors/generated/entrypoint.json
