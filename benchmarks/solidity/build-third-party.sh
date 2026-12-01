#!/usr/bin/env bash
# Builds the pinned third-party verifiers. Foreign function calls stay disabled.
set -euo pipefail

cd "$(dirname "$0")/third_party"
export FOUNDRY_FFI=false
(cd ethdilithium && forge build --skip script)
(cd slhdsa && forge build)
