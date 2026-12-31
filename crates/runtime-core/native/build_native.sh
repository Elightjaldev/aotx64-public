#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
revision=26.3.11579264
bin=''
for ndk in "${ANDROID_NDK_HOME:-}" "${ANDROID_HOME:-$HOME/Android/Sdk}/ndk/$revision" \
           "${ANDROID_SDK_ROOT:-$HOME/Android/Sdk}/ndk/$revision" "$HOME/Android/Sdk/ndk/$revision"; do
    [[ -n $ndk && -f $ndk/source.properties ]] || continue
    grep -Fxq "Pkg.Revision = $revision" "$ndk/source.properties" || continue
    tools="$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin"
    [[ -x $tools/clang && -x $tools/llvm-ar ]] || continue
    bin=$tools
    break
done
if [[ -z $bin ]]; then echo "FAIL Android NDK $revision not found" >&2; exit 1; fi
out=../../../target/native-arm64
mkdir -p "$out"
flags=(--target=aarch64-linux-android21 -ffixed-x18 -Wall -Wextra -Werror -O2)
for src in rt_memfd.c rt_sig.c rt_trampoline.S rt_smoke.c; do
    "$bin/clang" "${flags[@]}" -c "$src" -o "$out/${src%.*}.o"
done
rm -f -- "$out/libaotx_rt.a"
"$bin/llvm-ar" rcsD "$out/libaotx_rt.a" "$out"/{rt_memfd,rt_sig,rt_trampoline}.o
"$bin/clang" "${flags[@]}" -Wl,-z,max-page-size=16384 -Wl,-z,noexecstack \
    "$out/rt_smoke.o" "$out/libaotx_rt.a" -o "$out/rt_smoke"
echo "PASS NDK $revision: target/native-arm64 (Android API 21, -ffixed-x18)"
