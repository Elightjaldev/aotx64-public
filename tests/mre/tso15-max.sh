#!/usr/bin/env bash
# Run from the repo root after staging the W6-2 ARM64 probe and host libraries.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
N=crates/runtime-core/native
rg -q 'TSO15 long leaf' "$N/w6_2_runner.c"
if [[ ${1:-} == --host ]];then
    tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
    for san in address,undefined thread; do
        for name in sync fallback prefs; do
            clang -O1 -g -Wall -Werror -fsanitize="$san" -fno-sanitize-recover=all -I"$N" \
                -ffunction-sections -fdata-sections -Wl,--gc-sections "tests/mre/tso15_$name.c" \
                -ldl -lm -pthread -o "$tmp/$name"
            mkdir "$tmp/$san-$name"
            (cd "$tmp/$san-$name" && ASAN_OPTIONS=detect_leaks=1 "$tmp/$name")
        done
    done
    exit
fi
bash "$N/build_w6_2_runner.sh" --live
