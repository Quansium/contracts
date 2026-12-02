#!/usr/bin/env bash
# Builds every measured verifier to WebAssembly.
set -euo pipefail

cd "$(dirname "$0")"
out="${1:-artifacts}"
target="${CARGO_TARGET_DIR:-target}"
mkdir -p "$out"

build() {
  local package="$1" feature="$2"
  cargo build --locked --quiet --release --lib \
    --target wasm32-unknown-unknown \
    --package "$package" --no-default-features --features "$feature"
  cp "$target/wasm32-unknown-unknown/release/${package//-/_}.wasm" \
    "$out/$package-$feature.wasm"
}

for package in mldsa-fips204 mldsa-libcrux mldsa-rustcrypto; do
  for feature in p44 p65 p87; do
    build "$package" "$feature"
  done
done

for package in slhdsa-fips205 slhdsa-rustcrypto; do
  for feature in sha2-128s shake128s sha2-192s shake192s sha2-192f shake192f; do
    build "$package" "$feature"
  done
done

ls -l "$out"
