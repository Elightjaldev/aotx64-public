#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../../.."
export LC_ALL=C CARGO_NET_OFFLINE=true
native=crates/runtime-core/native
arm=target/native-arm64
work=target/w63b
stage=$(realpath -m -- "${AOTX_W63_STAGING_DIR:-$HOME/aotx64_staging/w63}")
export AOTX_W63_STAGING_DIR=$stage
ext=$stage/compiled
case ${1:-} in
    ''|--live|--host-asan|--host-tsan|--host-fex|--prepare) ;;
    *) echo 'usage: build_w6_3b_runner.sh [--prepare|--host-asan|--host-tsan|--host-fex|--live]' >&2; exit 2;;
esac
[[ $(uname -m) == x86_64 ]]
for flag in avx avx2 fma bmi1 bmi2; do
    grep -qw "$flag" /proc/cpuinfo || { echo "Missing host extension: $flag" >&2; exit 2; }
done
mkdir -p "$work" "$arm"
common=(-std=gnu11 -Wall -Wextra -Werror -O2 -ffp-contract=off)
cargo build --quiet --locked --offline -p cli
python3 "$native/w6_3b_fex_prep.py"
clang "${common[@]}" "$native/w6_3b_difffuzz_host.c" -o "$work/gen"
"$work/gen" "$work/golden_x64.bin" "$work/fuzz.s"
clang --target=x86_64-pc-windows-msvc -c "$work/fuzz.s" -o "$work/fuzz.obj"
lld-link /machine:x64 /entry:probe /subsystem:console /nodefaultlib /timestamp:0 /fixed \
    /base:0x40000000 /filealign:4096 "/out:$work/fuzz.exe" "$work/fuzz.obj"
target/debug/recomp-cli compile "$work/fuzz.exe" --compact-map --preserve-flags --stats-json -o "$work/fuzz.aot"
target/debug/recomp-cli verify-map "$work/fuzz.aot" --format json
inputs=("$work"/{fuzz.exe,fuzz.aot,golden_x64.bin,fex_bundle.bin} "$ext"/fex.{meta,exe,aot})
sha256sum "${inputs[@]}" "$ext"/{classification.json,fex.arm} >"$work/inputs.sha256"
if [[ ${1:-} == --prepare ]]; then exit 0; fi
src=("$native"/{w6_3b_runner.c,w4_1_interp.c})
if [[ ${1:-} == --host-* ]]; then
    # Fixed low guest addresses overlap sanitizer shadow. Run the entire seeded
    # suite and validate the FEX image in sanitizer builds, --host-fex separately.
    host=--host
    opts=()
    case $1 in
        --host-fex) host=$1;;
        --host-asan) opts=(-fsanitize=address,undefined);;
        --host-tsan) opts=(-fsanitize=thread);;
    esac
    clang "${common[@]}" -O1 -g -pthread "${opts[@]}" -fno-sanitize-recover=all -fno-omit-frame-pointer \
        "${src[@]}" -o "$work/${1#--}"
    ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 TSAN_OPTIONS=halt_on_error=1 \
        "$work/${1#--}" "$host" "${inputs[@]}"
    exit 0
fi
bash "$native/build_native.sh"
rev=26.3.11579264
for ndk in "${ANDROID_NDK_HOME:-}" "${ANDROID_HOME:-$HOME/Android/Sdk}/ndk/$rev" \
           "${ANDROID_SDK_ROOT:-$HOME/Android/Sdk}/ndk/$rev" "$HOME/Android/Sdk/ndk/$rev"; do
    bin=$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin
    [[ -x $bin/clang ]] && grep -Fxq "Pkg.Revision = $rev" "$ndk/source.properties" && break
    bin=''
done
[[ $bin ]] || exit 1
cc=("$bin/clang" --target=aarch64-linux-android28 -ffixed-x18)
runner=$arm/w6_3b_runner
"${cc[@]}" "${common[@]}" "${src[@]}" "$native"/{w4_1_jit.c,w4_1_trampoline.S} "$arm/libaotx_rt.a" \
    -Wl,-z,max-page-size=16384,-z,noexecstack -o "$runner"
"$bin/llvm-readelf" -lWs "$runner" | awk '
 /__emutls_get_address/ {err=1}
 $1=="LOAD" {print;loads++; if ($NF!="0x4000") err=1}
 $1=="GNU_STACK" {print;stack=($7=="RW")}
 END {exit(err||!stack||!loads)}'
rc=0
emitted=("$ext/fex.arm")
if [[ ${1:-} == --live ]]; then
    dev=(adb -s "${ANDROID_SERIAL:?set ANDROID_SERIAL}")
    [[ $("${dev[@]}" shell getprop ro.product.model | tr -d '\r') == RMX5051 ]]
    dir=/data/local/tmp/aotx_w63b_$$
    "${dev[@]}" shell "mkdir '$dir'"
    trap '"${dev[@]}" shell "rm -rf -- $dir"' EXIT
    "${dev[@]}" push "$runner" "${inputs[@]}" "$dir/" >/dev/null
    # Keep failing test output and scan the code even if a test fails.
    "${dev[@]}" shell "cd '$dir' && chmod 700 w6_3b_runner && timeout 150 ./w6_3b_runner --live ${inputs[*]##*/}" || rc=$?
    "${dev[@]}" pull "$dir/jit.bin" "$work/jit.bin" >/dev/null
    "${dev[@]}" pull "$dir/fex.jit" "$ext/fex.jit" >/dev/null
    emitted+=("$work/jit.bin" "$ext/fex.jit")
fi
# Keep even the scan object external as it contains FEX-derived ARM code.
TMPDIR=$ext python3 - "$work/fuzz.aot" "${emitted[@]}" <<'PY' | TMPDIR=$ext "${cc[@]}" -x assembler -c - -o "$ext/scan.o"
import struct,sys,pathlib
buf=pathlib.Path(sys.argv[1]).read_bytes()
off,n=struct.unpack_from('<QQ',buf,64)
print('.text')
for src in [buf[off:off+n],*(pathlib.Path(f).read_bytes() for f in sys.argv[2:])]:
    if not src: raise ValueError('empty scan')
    for value, in struct.iter_unpack('<I',src): print(f'.inst 0x{value:08x}')
PY
bash scripts/gates/g2_abi_audit.sh --require-scan --scan "$runner" --scan "$ext/scan.o"
exit "$rc"
