#!/bin/bash
set -eu
cd "$(dirname "$0")/../.."
n=crates/runtime-core/native
mkdir -p target/w9
export ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 TSAN_OPTIONS=halt_on_error=1
for san in address,undefined thread; do
    clang -std=gnu11 -Wall -Wextra -Werror -fsanitize="$san" -fno-sanitize-recover=all -fno-omit-frame-pointer -O1 -g -pthread -I"$n" tests/mre/w9_channels.c "$n/w9_audio_aaudio.c" -lm -o "target/w9/pcm-$san"
    "target/w9/pcm-$san"
done
