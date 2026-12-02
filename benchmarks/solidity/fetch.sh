#!/usr/bin/env bash
# Fetches third-party verifiers at pinned commits. They are measured only and
# are not part of any Quansium product.
set -euo pipefail

cd "$(dirname "$0")"
mkdir -p third_party

pin() {
  local name="$1" url="$2" commit="$3"
  if [ ! -d "third_party/$name/.git" ]; then
    git clone --quiet "$url" "third_party/$name"
  fi
  git -C "third_party/$name" fetch --quiet origin "$commit"
  git -C "third_party/$name" checkout --quiet --detach "$commit"
  git -C "third_party/$name" submodule update --quiet --init --recursive
  echo "$name $(git -C "third_party/$name" rev-parse HEAD)"
}

pin ethdilithium https://github.com/ZKNoxHQ/ETHDILITHIUM d46aa70004de4ef9cd39c37a14154189d258495a
pin slhdsa https://github.com/skalenetwork/slhdsa-solidity 30b9d8bdeb2cf28a6fb7f8885b83f14b07049dc6
