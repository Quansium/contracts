#!/usr/bin/env bash
# Runs the NIST vectors against every measured verifier on the host.
set -euo pipefail

cd "$(dirname "$0")"

run() {
  local package="$1" feature="$2"
  cargo test --locked --quiet --release --package "$package" \
    --no-default-features --features "$feature" --test acvp >/dev/null
  echo "ok $package $feature"
}

for package in mldsa-fips204 mldsa-libcrux mldsa-rustcrypto; do
  for feature in p44 p65 p87; do
    run "$package" "$feature"
  done
done

for package in slhdsa-fips205 slhdsa-rustcrypto; do
  for feature in sha2-128s shake128s sha2-192s shake192s sha2-192f shake192f; do
    run "$package" "$feature"
  done
done
