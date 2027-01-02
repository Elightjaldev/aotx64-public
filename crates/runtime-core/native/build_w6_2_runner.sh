#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../../.."
export CARGO_NET_OFFLINE=true LC_ALL=C.UTF-8

native=crates/runtime-core/native
arm=target/native-arm64
work=target/w62
stage=${AOTX_W62_STAGING_DIR:-$HOME/aotx64_staging/w62}
mkdir -p "$arm" "$work"

case ${1:-} in
    ''|--arm64|--dev-apk|--host-asan|--host-tsan|--live) ;;
    *) echo "usage: $0 [--arm64|--dev-apk|--host-asan|--host-tsan|--live]" >&2; exit 2 ;;
esac

probe_exe=target/w52c/dx11_window_probe.exe
probe_aot=target/w52c/dx11_window_probe.aot
if [[ ! -f $probe_exe || ! -f $probe_aot ]]; then
    bash "$native/build_w5_2c_runner.sh" --probe
fi

cat > "$work/unixlib.map" <<'MAP'
{ global: __wine_unix_call_funcs; local: *; };
MAP

common=(-std=gnu11 -Wall -Wextra -Werror -fvisibility=hidden -fPIC -ffunction-sections -fdata-sections -pthread)

if [[ ${1:-} == --host-* ]]; then
    case $1 in
        --host-asan) san=address,undefined ;;
        --host-tsan) san=thread ;;
    esac
    out="$work/$san"
    mkdir -p "$out"
    opts=("${common[@]}" -O1 -g -fno-omit-frame-pointer -fsanitize="$san" -fno-sanitize-recover=all)
    cat > "$work/hodll.map" <<'MAP'
{ global: aotx_hodll64_*; local: *; };
MAP
    clang "${opts[@]}" -shared -Wl,--gc-sections -Wl,--version-script="$work/hodll.map" \
        -Wl,-soname,libaotx_hodll64.so \
        "$native"/w4_1_interp.c "$native"/w4_2_vmem.c "$native"/w4_2_mt.c "$native"/w5_2_hodll64.c \
        -o "$out/libaotx_hodll64.so"
    clang "${opts[@]}" -shared -Wl,--gc-sections -Wl,--version-script="$work/unixlib.map" \
        -Wl,-soname,aotx64ec.so "$native/w6_2_unixlib.c" "$native/w6_2_jit.c" "$native/w7_1_platform.c" -ldl -lm -o "$out/aotx64ec.so"
    clang "${opts[@]}" "$native/w6_2_runner.c" "$native/w7_1_platform.c" -ldl -o "$out/w6_2_runner"
    export ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 TSAN_OPTIONS=halt_on_error=1
    "$out/w6_2_runner" --host "$out/aotx64ec.so" "$out/libaotx_hodll64.so" "$probe_exe" "$probe_aot"
    exit 0
fi

# 1. Build libaotx_hodll64.so (reusing W5-2b/W6-1 build script).
if [[ ${1:-} != --dev-apk || ! -s $arm/libaotx_hodll64.so ]] ||
   [[ -n $(find "$native" -maxdepth 1 \( -name 'w[45]*' -o -name build_w5_2b_runner.sh \) -newer "$arm/libaotx_hodll64.so" -print -quit) ]]; then
bash "$native/build_w5_2b_runner.sh" > "$work/w52b-build.log" 2>&1 || { tail -n 40 "$work/w52b-build.log"; exit 1; }

fi

# 2. Locate exact NDK 26.3.11579264 toolchain.
revision=26.3.11579264
bin=''
for ndk in "${ANDROID_NDK_HOME:-}" "${ANDROID_NDK_ROOT:-}" \
           "${ANDROID_HOME:-$HOME/Android/Sdk}/ndk/$revision" \
           "${ANDROID_SDK_ROOT:-$HOME/Android/Sdk}/ndk/$revision" \
           "$HOME/Android/Sdk/ndk/$revision"; do
    cand="$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin"
    if [[ -x $cand/clang ]] && grep -Fxq "Pkg.Revision = $revision" "$ndk/source.properties" 2>/dev/null; then
        bin=$cand
        break
    fi
done
[[ $bin ]] || { echo "Missing NDK $revision" >&2; exit 1; }
cc="$bin/clang"

# 3. Compile aotx64ec.so and w6_2_runner for Android ARM64 API 28 (zero x18, zero emutls, 16K LOAD).
flags=(--target=aarch64-linux-android28 -ffixed-x18 -O2 "${common[@]}")
ldopts=(-Wl,-z,max-page-size=16384 -Wl,-z,noexecstack -Wl,-z,now -Wl,-z,defs -Wl,--gc-sections)

"$cc" "${flags[@]}" -c "$native/w7_1_platform.c" -o "$arm/w7_1_platform.o"
"$cc" "${flags[@]}" -c "$native/w6_2_jit.c" -o "$arm/w6_2_jit.o"
"$cc" "${flags[@]}" -c "$native/w6_2_unixlib.c" -o "$arm/w6_2_unixlib.o"
"$cc" "${flags[@]}" "${ldopts[@]}" -shared -Wl,--version-script="$work/unixlib.map" \
    -Wl,-soname,aotx64ec.so "$arm/w6_2_unixlib.o" "$arm/w6_2_jit.o" "$arm/w7_1_platform.o" -ldl -lm -o "$arm/aotx64ec.so"

"$cc" "${flags[@]}" -c "$native/w6_2_runner.c" -o "$arm/w6_2_runner.o"
"$cc" "${flags[@]}" "${ldopts[@]}" -pie "$arm/w6_2_runner.o" "$arm/w7_1_platform.o" -ldl -o "$arm/w6_2_runner"

# 4. Compile aotx64ec.dll as ARM64EC PE DLL using staged llvm-mingw (only ntdll.dll imports!).
mingw_bin="${AOTX_LLVM_MINGW_BIN:-$stage/toolchain/llvm-mingw/bin}"
ec_cc="$mingw_bin/arm64ec-w64-mingw32-clang"
[[ -x $ec_cc ]] || { echo "Missing arm64ec-w64-mingw32-clang at $ec_cc" >&2; exit 1; }

dll=$arm/aotx64ec.dll
if [[ ! -s $dll || $native/w6_2_aotx64ec_dll.c -nt $dll || $native/w6_2_aotx64ec.def -nt $dll ||
      $native/w6_2_unixlib.h -nt $dll || $ec_cc -nt $dll || ${BASH_SOURCE[0]} -nt $dll ]]; then
"$ec_cc" -std=gnu11 -Wall -Wextra -Werror -O2 -fno-builtin -fno-stack-protector \
    -c "$native/w6_2_aotx64ec_dll.c" -o "$work/w6_2_aotx64ec_dll.o"
"$ec_cc" -shared -nostdlib -Wl,-e,"#DllMain" -Wl,-Xlink=-merge:.hexpthk=.text \
    "$work/w6_2_aotx64ec_dll.o" "$native/w6_2_aotx64ec.def" \
    -lmingwex -lntdll -o "$dll.tmp"
mv "$dll.tmp" "$dll"
else
    echo 'Reusing aotx64ec.dll'
fi
[[ ${1:-} != --dev-apk ]] || exit 0

# 5. Run G2 ABI & x18/W^X audit across all W6-2 ARM64 ELFs and objects.
bash scripts/gates/g2_abi_audit.sh --require-scan \
    --scan "$arm/w7_1_platform.o" \
    --scan "$arm/w6_2_jit.o" \
    --scan "$arm/w6_2_unixlib.o" \
    --scan "$arm/aotx64ec.so" \
    --scan "$arm/w6_2_runner.o" \
    --scan "$arm/w6_2_runner" \
    --scan "$arm/libaotx_hodll64.so" | tee "$work/g2.log"

# 6. Strict ELF & ARM64EC PE verification.
LC_ALL=C python3 - "$bin" "$mingw_bin" "$arm/aotx64ec.so" "$arm/w6_2_runner" \
    "$arm/w6_2_unixlib.o" "$arm/w6_2_jit.o" "$arm/w6_2_runner.o" "$arm/w7_1_platform.o" "$arm/aotx64ec.dll" <<'PY'
import re, subprocess, sys
ndk_bin, mingw_bin, unixlib, runner, uobj, jobj, robj, pobj, dll = sys.argv[1:]
def out(*cmd): return subprocess.check_output(cmd, text=True)

for path in (unixlib, runner):
    info = out('readelf', '-lWd', path)
    loads = [s.split() for s in info.splitlines() if s.strip().startswith('LOAD ')]
    stack = [s.split() for s in info.splitlines() if s.strip().startswith('GNU_STACK ')]
    assert loads and all(s[-1] == '0x4000' and not set('WE').issubset(''.join(s[6:-1])) for s in loads), (path, loads)
    assert len(stack) == 1 and stack[0][6:-1] == ['RW'], (path, stack)
    deps = set(re.findall(r'\(NEEDED\).*?\[(.*?)\]', info))
    assert deps and deps <= {'libc.so', 'libdl.so'}, (path, deps)

exports = [r.split()[-1] for r in out(ndk_bin + '/llvm-nm', '-D', '--defined-only', unixlib).splitlines()]
assert exports == ['__wine_unix_call_funcs'], exports
assert '__emutls_get_address' not in out('readelf', '-rW', uobj, jobj, robj, pobj, unixlib, runner)
assert '__emutls_get_address' not in out(ndk_bin + '/llvm-objdump', '-dr', uobj, jobj, robj, pobj, unixlib, runner)

# Verify ARM64EC PE DLL: ONLY ntdll.dll imports, CHPEMetadataPointer != 0, required exports.
ro = mingw_bin + '/llvm-readobj'
imp = out(ro, '--coff-imports', dll)
imp_dlls = {m.lower() for m in re.findall(r'^\s*Name:\s*(\S+\.dll)\s*$', imp, re.M | re.I)}
assert imp_dlls == {'ntdll.dll'}, f'Unexpected imports in aotx64ec.dll: {imp_dlls}'
lc = out(ro, '--coff-load-config', dll)
m_chpe = re.search(r'CHPEMetadataPointer:\s*(0x[0-9a-fA-F]+)', lc)
assert m_chpe and int(m_chpe.group(1), 16) != 0, lc
assert 'ARM64EC' in lc and 'RedirectionMetadata' in lc, lc
exp = out(ro, '--coff-exports', dll)
exp_names = set(re.findall(r'^\s*Name:\s*(\S+)\s*$', exp, re.M))
required = {
    'ExitToX64', 'DispatchJump', 'RetToEntryThunk', 'BeginSimulation',
    'ProcessInit', 'ProcessTerm', 'ThreadInit', 'ThreadTerm',
    'BTCpu64FlushInstructionCache', 'BTCpu64IsProcessorFeaturePresent',
    'BTCpu64NotifyMemoryDirty', 'BTCpu64NotifyReadFile', 'FlushInstructionCacheHeavy',
    'NotifyMapViewOfSection', 'NotifyMemoryAlloc', 'NotifyMemoryFree',
    'NotifyMemoryProtect', 'NotifyUnmapViewOfSection', 'ResetToConsistentState',
    'UpdateProcessorInformation',
    'BTCpuProcessInit', 'BTCpuThreadInit', 'BTCpuThreadTerm', 'BTCpuSimulate',
    'BTCpuFlushInstructionCache2', 'BTCpuNotifyMemoryDirty', 'BTCpuNotifyMemoryProtect',
    'BTCpuNotifyUnmapViewOfSection', 'BTCpuGetContext', 'BTCpuSetContext',
    'BTCpuResetToConsistentState',
}
missing = required - exp_names
assert not missing, f'Missing exports: {sorted(missing)}'
print(f'PASS ELF+PE: LOAD=0x4000 GNU_STACK=RW NEEDED=libc,libdl emutls=0 exports=1(unixlib),{len(exp_names)}(dll) imports=ntdll.dll CHPE=ok')
PY

if [[ ${1:-} == --live ]]; then
    dev=(adb)
    [[ -z ${ANDROID_SERIAL:-} ]] || dev+=(-s "$ANDROID_SERIAL")
    [[ $("${dev[@]}" shell getprop ro.product.model | tr -d '\r') == RMX5051 ]]
    dir=$("${dev[@]}" shell 'mktemp -d /data/local/tmp/aotx-w62.XXXXXXXX' | tr -d '\r')
    [[ $dir =~ ^/data/local/tmp/aotx-w62\.[a-zA-Z0-9]{8}$ ]]
    clean() { "${dev[@]}" shell "rm -rf '$dir' && test ! -e '$dir'"; }
    trap clean EXIT
    "${dev[@]}" push "$arm/aotx64ec.so" "$arm/libaotx_hodll64.so" "$arm/w6_2_runner" \
        "$probe_exe" "$probe_aot" "$dir/" >&2
    "${dev[@]}" shell "cd '$dir' && chmod 700 w6_2_runner && timeout 60 ./w6_2_runner --live ./aotx64ec.so ./libaotx_hodll64.so ./dx11_window_probe.exe ./dx11_window_probe.aot"
    clean
    trap - EXIT
fi
