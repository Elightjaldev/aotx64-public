#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../../.."
native=crates/runtime-core/native
arm=target/native-arm64
host=target/native-x64
revision=26.3.11579264
clang=''
for root in "${ANDROID_NDK_HOME:-}" "${ANDROID_HOME:-$HOME/Android/Sdk}/ndk/$revision" \
    "${ANDROID_SDK_ROOT:-$HOME/Android/Sdk}/ndk/$revision" "$HOME/Android/Sdk/ndk/$revision"; do
    [[ -n $root && -x $root/toolchains/llvm/prebuilt/linux-x86_64/bin/clang ]] || continue
    grep -Fxq "Pkg.Revision = $revision" "$root/source.properties" || continue
    clang="$root/toolchains/llvm/prebuilt/linux-x86_64/bin/clang"
    break
done
[[ -n $clang ]] || { echo "Missing NDK $revision" >&2; exit 1; }
flags=(--target=aarch64-linux-android21 -ffixed-x18 -Wall -Wextra -Werror -O2)
if [[ ${1:-} == --emitted ]]; then
    # .inst ensures the ELF mapping symbol is code ($x), not literal data ($d).
    "$clang" "${flags[@]}" -c "$arm/w1_2_emitted_check.S" -o "$arm/w1_2_emitted_check.o"
    exit 0
fi
bash "$native/build_native.sh"
mkdir -p "$host"
"${CC:-cc}" -Wall -Wextra -Werror -O2 -Wl,-z,noexecstack "$native/w1_2_host_x64.c" -o "$host/w1_2_host_x64"
"$clang" "${flags[@]}" -c "$native/w1_2_runner.c" -o "$arm/w1_2_runner.o"
"$clang" "${flags[@]}" -Wl,-z,max-page-size=16384 -Wl,-z,noexecstack "$arm/w1_2_runner.o" "$arm/libaotx_rt.a" -o "$arm/w1_2_runner"
echo 'PASS W1-2 runners: target/native-x64/w1_2_host_x64, target/native-arm64/w1_2_runner'
