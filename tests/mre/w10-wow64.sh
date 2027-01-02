#!/usr/bin/env bash
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
n=$PWD/crates/runtime-core/native; out=$PWD/target/w9/w10
stage=${AOTX_W62_STAGING_DIR:-$HOME/aotx64_staging/w62}
mkdir -p "$out"
bash "$n/w10_pe.sh" "$stage" "$out"
common=(-O1 -g -std=gnu11 -Wall -Wextra -Werror -fPIC -fvisibility=hidden -pthread -I"$n")
build() {
    "$cc" "${common[@]}" "$@" tests/mre/w10_cpu.c -ldl -o "$dir/w10_cpu"
    "$cc" "${common[@]}" "$@" -shared tests/mre/w10_mode_test.c "$n"/{w6_2_jit,w7_1_platform}.c -ldl -lm -o "$dir/aotx64ec.so"
}
export AOTX_VA_TRACE=1 ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 TSAN_OPTIONS=halt_on_error=1
if [[ ${1:-} == --live ]]; then
    ndk=${ANDROID_NDK_HOME:-${ANDROID_HOME:-$HOME/Android/Sdk}/ndk/26.3.11579264}
    cc=$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android28-clang
    dir=$out/arm64; mkdir -p "$dir"; build -ffixed-x18 -Wl,-z,max-page-size=16384
    remote=$(adb shell 'mktemp -d /data/local/tmp/aotx-w10.XXXXXXXX' | tr -d '\r')
    [[ $remote =~ ^/data/local/tmp/aotx-w10\.[a-zA-Z0-9]{8}$ ]]
    trap 'adb shell "rm -rf $remote"' EXIT
    adb push "$dir"/{w10_cpu,aotx64ec.so} "$out/hello_x86.exe" "$remote/" >/dev/null
    adb shell "cd $remote && chmod 700 w10_cpu && AOTX_VA_TRACE=1 ./w10_cpu ./aotx64ec.so hello_x86.exe"
else
    cc=clang
    for san in address,undefined thread; do
        dir=$(mktemp -d); trap 'rm -rf "$dir"' EXIT
        build -fsanitize="$san" -fno-sanitize-recover=all -fno-omit-frame-pointer
        (cd "$dir" && ./w10_cpu ./aotx64ec.so "$out/hello_x86.exe")
        rm -rf "$dir"; trap - EXIT
    done
fi
