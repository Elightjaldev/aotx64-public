#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
# Serialize libtest output. Cargo's own build progress is on stderr; only the
# elapsed time in libtest's summary is removed from the two stdout streams.
export RUST_TEST_THREADS=1
for run in 1 2; do
    if ! cargo test -p oracle-fuzz -- --nocapture > "$work/$run.log"; then
        cat "$work/$run.log" >&2
        exit 1
    fi
    sed -E '/^test result:/s/; finished in [0-9.]+s$//' "$work/$run.log" > "$work/$run.stable"
    if ! grep -q 'oracle-diff:' "$work/$run.stable" || [[ $(grep -c 'oracle-step:' "$work/$run.stable") != 8 ]]; then
        echo 'FAIL G6: missing state diff or reference trace' >&2
        exit 1
    fi
done
cat "$work/1.log"
if ! cmp -s "$work/1.stable" "$work/2.stable"; then
    echo 'FAIL G6: different oracle output' >&2
    diff -u "$work/1.stable" "$work/2.stable" >&2 || true
    exit 1
fi
echo 'PASS G6 oracle: 2 matching runs'
