#!/usr/bin/env bash
# Generates the measurement samples.
set -euo pipefail

cd "$(dirname "$0")"
cargo run --release --locked --quiet --package generate -- ../vectors/generated/samples
