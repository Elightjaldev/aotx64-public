#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
if (( $# > 1 )) || [[ $# == 1 && $1 != --skip-android ]]; then
    echo 'Usage: g1_build_lint.sh [--skip-android]' >&2
    exit 2
fi
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
if [[ ${1:-} == --skip-android ]]; then
    echo 'SKIP Android: --skip-android'
else
    cargo check --workspace --target aarch64-linux-android
fi
cargo run --quiet -p cli -- --abi-check
