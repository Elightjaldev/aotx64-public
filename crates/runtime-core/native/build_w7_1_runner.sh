#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../../.."
export CARGO_NET_OFFLINE=true LC_ALL=C.UTF-8

native=crates/runtime-core/native
arm=target/native-arm64
work=target/w71
mkdir -p "$arm" "$work"

mode=${1:---arm64}
case $mode in
    --probe|--host-asan|--host-tsan|--arm64|--live) ;;
    *) echo "usage: $0 [--probe|--host-asan|--host-tsan|--arm64|--live]" >&2; exit 2 ;;
esac

find_ndk_bin() {
    local revision=26.3.11579264 ndk cand
    for ndk in "${ANDROID_NDK_HOME:-}" "${ANDROID_NDK_ROOT:-}" \
               "${ANDROID_HOME:-$HOME/Android/Sdk}/ndk/$revision" \
               "${ANDROID_SDK_ROOT:-$HOME/Android/Sdk}/ndk/$revision" \
               "$HOME/Android/Sdk/ndk/$revision"; do
        cand="$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin"
        if [[ -x $cand/clang ]] && grep -Fxq "Pkg.Revision = $revision" "$ndk/source.properties" 2>/dev/null; then
            echo "$cand"
            return 0
        fi
    done
    echo "Missing Android NDK $revision" >&2
    return 1
}

# 1. Build recomp-cli and compile PE32+ probes + all 5 .aot variants deterministically (2 runs + cmp).
cargo build -q --offline --locked -p cli
cli=target/debug/recomp-cli

tso_exports=(
    /export:tso_probe_entry /export:mp_writer_batch /export:mp_reader_batch
    /export:lb_t0_batch /export:lb_t1_batch /export:corr_writer_batch /export:corr_reader_batch
    /export:sb_nofence_t0_batch /export:sb_nofence_t1_batch
    /export:sb_mfence_t0_batch /export:sb_mfence_t1_batch
    /export:sb_xchg_t0_batch /export:sb_xchg_t1_batch /export:tso_bench_kernel
)
fp_exports=(/export:fp_bench_entry /export:fp_skin_aabb_kernel /export:fp_exact_mat_aabb_kernel)

for run in first second; do
    out="$work/$run"
    mkdir -p "$out"
    clang --target=x86_64-pc-windows-msvc -O2 -c "$native/w7_1_tso_probe_src.c" -o "$out/tso.obj"
    lld-link /machine:x64 /entry:tso_probe_entry /subsystem:console /nodefaultlib /timestamp:0 \
        /fixed /base:0x40000000 /filealign:4096 "${tso_exports[@]}" \
        /out:"$out/w7_1_tso_probe.exe" "$out/tso.obj"

    clang --target=x86_64-pc-windows-msvc -O2 -mavx2 -mfma -c "$native/w7_1_fp_bench_src.c" -o "$out/fp.obj"
    lld-link /machine:x64 /entry:fp_bench_entry /subsystem:console /nodefaultlib /timestamp:0 \
        /fixed /base:0x40000000 /filealign:4096 "${fp_exports[@]}" \
        /out:"$out/w7_1_fp_bench.exe" "$out/fp.obj"

    for tm in off barrier lrcpc2; do
        "$cli" compile "$out/w7_1_tso_probe.exe" --compact-map --preserve-flags \
            --tso-mode "$tm" --emit-hwcap-meta "$out/w7_1_tso_${tm}.aot.hwcap" \
            -o "$out/w7_1_tso_${tm}.aot" --stats-json > "$out/w7_1_tso_${tm}.stats.json"
        "$cli" verify-map "$out/w7_1_tso_${tm}.aot" --format json > "$out/w7_1_tso_${tm}.verify.json"
    done

    "$cli" compile "$out/w7_1_fp_bench.exe" --compact-map --preserve-flags \
        --emit-hwcap-meta "$out/w7_1_fp_strict.aot.hwcap" \
        -o "$out/w7_1_fp_strict.aot" --stats-json > "$out/w7_1_fp_strict.stats.json"
    "$cli" verify-map "$out/w7_1_fp_strict.aot" --format json > "$out/w7_1_fp_strict.verify.json"

    "$cli" compile "$out/w7_1_fp_bench.exe" --compact-map --preserve-flags \
        --fast-fp --emit-hwcap-meta "$out/w7_1_fp_fast.aot.hwcap" \
        -o "$out/w7_1_fp_fast.aot" --stats-json > "$out/w7_1_fp_fast.stats.json"
    "$cli" verify-map "$out/w7_1_fp_fast.aot" --format json > "$out/w7_1_fp_fast.verify.json"
done

for f in w7_1_tso_probe.exe w7_1_fp_bench.exe \
         w7_1_tso_off.aot w7_1_tso_off.aot.hwcap \
         w7_1_tso_barrier.aot w7_1_tso_barrier.aot.hwcap \
         w7_1_tso_lrcpc2.aot w7_1_tso_lrcpc2.aot.hwcap \
         w7_1_fp_strict.aot w7_1_fp_strict.aot.hwcap \
         w7_1_fp_fast.aot w7_1_fp_fast.aot.hwcap; do
    cmp "$work/first/$f" "$work/second/$f"
    cp "$work/first/$f" "$work/$f"
done

python3 - "$work/first" <<'PY'
import json, pathlib, sys
d = pathlib.Path(sys.argv[1])
for name in ('w7_1_tso_off', 'w7_1_tso_barrier', 'w7_1_tso_lrcpc2', 'w7_1_fp_strict', 'w7_1_fp_fast'):
    st = json.loads((d / f'{name}.stats.json').read_text())
    vm = json.loads((d / f'{name}.verify.json').read_text())
    assert st['deopt'] == 0 and st['lifted'] > 0, (name, st)
    assert st['format_variant'] == 'v1.1' and vm.get('ok', True) is not False, (name, st, vm)
    print(f"PASS probe {name}: lifted={st['lifted']} deopt={st['deopt']} code={st['code_bytes_unpadded']}B")
PY
sha256sum "$work"/w7_1_{tso_off,tso_barrier,tso_lrcpc2,fp_strict,fp_fast}.aot

if [[ $mode == --probe ]]; then
    exit 0
fi

common=(-std=gnu11 -Wall -Wextra -Werror -fvisibility=hidden -fPIC -ffunction-sections -fdata-sections -pthread)

# 2. Host ASan+UBSan+LSan or Host TSan path.
if [[ $mode == --host-* ]]; then
    case $mode in
        --host-asan) san=address,undefined ;;
        --host-tsan) san=thread ;;
    esac
    out="$work/$san"
    mkdir -p "$out"
    opts=("${common[@]}" -O1 -g -fno-omit-frame-pointer -fsanitize="$san" -fno-sanitize-recover=all)
    cat > "$work/hodll.map" <<'MAP'
{ global: aotx_hodll64_*; local: *; };
MAP
    cat > "$work/unixlib.map" <<'MAP'
{ global: __wine_unix_call_funcs; local: *; };
MAP
    clang "${opts[@]}" -shared -Wl,--gc-sections -Wl,--version-script="$work/hodll.map" \
        -Wl,-soname,libaotx_hodll64.so \
        "$native"/w4_1_interp.c "$native"/w4_2_vmem.c "$native"/w4_2_mt.c "$native"/w5_2_hodll64.c \
        -o "$out/libaotx_hodll64.so"
    clang "${opts[@]}" -shared -Wl,--gc-sections -Wl,--version-script="$work/unixlib.map" \
        -Wl,-soname,aotx64ec.so "$native/w6_2_unixlib.c" "$native/w6_2_jit.c" "$native/w7_1_platform.c" -ldl \
        -o "$out/aotx64ec.so"
    clang "${opts[@]}" -I"$native" \
        "$native/w7_1_runner.c" "$native/w7_1_platform.c" \
        "$native/w4_1_interp.c" "$native/w4_2_vmem.c" -ldl -o "$out/w7_1_runner"

    export ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 \
           UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 \
           TSAN_OPTIONS=halt_on_error=1
    json=$("$out/w7_1_runner" --host "$out/aotx64ec.so" "$out/libaotx_hodll64.so" \
        "$work/w7_1_tso_probe.exe" "$work/w7_1_tso_barrier.aot")
    echo "$json"
    python3 -c 'import json,sys; d=json.loads(sys.argv[1]); assert d["w7_1_hwcap_mismatch_fallback_ok"] and d["w7_1_page16k_compat_ok"] and d["maps_scan_ok"] and d["aotx_wx_count"]==0 and d["total_wx_count"]==0, d' "$json"
    exit 0
fi

# 3. ARM64 Android API 28 build + AOT disassembly check + G2 + ELF invariants.
bash "$native/build_w6_2_runner.sh" > "$work/w62-build.log" 2>&1 || { tail -n 40 "$work/w62-build.log"; exit 1; }
bin=$(find_ndk_bin)
cc="$bin/clang"
flags=(--target=aarch64-linux-android28 -ffixed-x18 -O2 "${common[@]}")
ldopts=(-Wl,-z,max-page-size=16384 -Wl,-z,noexecstack -Wl,-z,now -Wl,-z,defs -Wl,--gc-sections)

mkdir -p "$work/arm64"
objs=()
for src in w7_1_platform.c w4_1_interp.c w4_2_vmem.c w7_1_runner.c; do
    obj="$work/arm64/${src%.*}.o"
    "$cc" "${flags[@]}" -I"$native" -c "$native/$src" -o "$obj"
    objs+=("$obj")
done
"$cc" "${flags[@]}" "${ldopts[@]}" -pie "${objs[@]}" -ldl -o "$arm/w7_1_runner"

# Extract AOT code sections into ELF objects via .inst for llvm-objdump & G2 scan.
emitted_objs=()
for name in w7_1_tso_off w7_1_tso_barrier w7_1_tso_lrcpc2 w7_1_fp_strict w7_1_fp_fast; do
    sfile="$work/arm64/${name}_emitted.S"
    ofile="$arm/${name}_emitted_check.o"
    python3 - "$work/${name}.aot" > "$sfile" <<'PY'
import pathlib, struct, sys
aot = pathlib.Path(sys.argv[1]).read_bytes()
off, sz = struct.unpack_from('<QQ', aot, 64)
assert off > 0 and sz > 0 and sz % 4 == 0 and off + sz <= len(aot)
print('.text')
for word, in struct.iter_unpack('<I', aot[off:off+sz]):
    print(f'.inst 0x{word:08x}')
PY
    "$cc" --target=aarch64-linux-android28 -ffixed-x18 -c "$sfile" -o "$ofile"
    emitted_objs+=("$ofile")
done

# Verify real FEAT_LRCPC2 instructions (ldapur* & stlur*) in w7_1_tso_lrcpc2.aot (0 <unknown>, 0 x18).
LC_ALL=C python3 - "$bin" "$arm/w7_1_tso_lrcpc2_emitted_check.o" "$arm/w7_1_runner" "${objs[@]}" <<'PY'
import re, subprocess, sys
ndk_bin, lrc_obj, runner, *objs = sys.argv[1:]
def out(*cmd): return subprocess.check_output(cmd, text=True)

dis = out(ndk_bin + '/llvm-objdump', '-d', '--no-show-raw-insn', lrc_obj)
assert '<unknown>' not in dis, 'unknown instruction in lrcpc2 AOT'
ldapur = re.findall(r'\bldapur[bhw]?\b', dis)
stlur  = re.findall(r'\bstlur[bhw]?\b', dis)
assert len(ldapur) > 0 and len(stlur) > 0, (len(ldapur), len(stlur))
assert not re.search(r'(?<![\w.$])[xw]18(?![\w.$])', dis), 'x18 in lrcpc2 AOT'

info = out('readelf', '-lWd', runner)
loads = [s.split() for s in info.splitlines() if s.strip().startswith('LOAD ')]
stack = [s.split() for s in info.splitlines() if s.strip().startswith('GNU_STACK ')]
assert loads and all(s[-1] == '0x4000' and not set('WE').issubset(''.join(s[6:-1])) for s in loads), loads
assert len(stack) == 1 and stack[0][6:-1] == ['RW'], stack
deps = set(re.findall(r'\(NEEDED\).*?\[(.*?)\]', info))
assert deps and deps <= {'libc.so', 'libdl.so'}, deps
assert '__emutls_get_address' not in out('readelf', '-rW', *objs, runner)
assert '__emutls_get_address' not in out(ndk_bin + '/llvm-objdump', '-dr', *objs, runner)
print(f'PASS W7-1 ARM64 ELF+LRCPC2: ldapur={len(ldapur)} stlur={len(stlur)} LOAD=0x4000 GNU_STACK=RW NEEDED={sorted(deps)} emutls=0')
PY

scan=()
for obj in "${objs[@]}" "$arm/w7_1_runner" "${emitted_objs[@]}"; do
    scan+=(--scan "$obj")
done
bash scripts/gates/g2_abi_audit.sh --require-scan "${scan[@]}" | tee "$work/g2.log"

# 4. Live execution on RMX5051 (always cleans up temp dir on exit).
if [[ $mode == --live ]]; then
    dev=(adb)
    [[ -z ${ANDROID_SERIAL:-} ]] || dev+=(-s "$ANDROID_SERIAL")
    [[ $("${dev[@]}" shell getprop ro.product.model | tr -d '\r') == RMX5051 ]]
    dir=$("${dev[@]}" shell 'mktemp -d /data/local/tmp/aotx_w71_XXXXXXXX' | tr -d '\r')
    [[ $dir =~ ^/data/local/tmp/aotx_w71_[a-zA-Z0-9]{8}$ ]]
    clean() { "${dev[@]}" shell "rm -rf '$dir' && test ! -e '$dir'"; }
    trap clean EXIT
    "${dev[@]}" push \
        "$arm/w7_1_runner" "$arm/aotx64ec.so" "$arm/libaotx_hodll64.so" \
        "$work/w7_1_tso_probe.exe" \
        "$work/w7_1_tso_off.aot" "$work/w7_1_tso_off.aot.hwcap" \
        "$work/w7_1_tso_barrier.aot" "$work/w7_1_tso_barrier.aot.hwcap" \
        "$work/w7_1_tso_lrcpc2.aot" "$work/w7_1_tso_lrcpc2.aot.hwcap" \
        "$work/w7_1_fp_bench.exe" \
        "$work/w7_1_fp_strict.aot" "$work/w7_1_fp_strict.aot.hwcap" \
        "$work/w7_1_fp_fast.aot" "$work/w7_1_fp_fast.aot.hwcap" \
        "$dir/" >&2
    json=$("${dev[@]}" shell "cd '$dir' && chmod 700 w7_1_runner && timeout 120 ./w7_1_runner --live ./aotx64ec.so ./libaotx_hodll64.so ./w7_1_tso_probe.exe ./w7_1_tso_off.aot ./w7_1_tso_barrier.aot ./w7_1_tso_lrcpc2.aot ./w7_1_fp_bench.exe ./w7_1_fp_strict.aot ./w7_1_fp_fast.aot")
    echo "$json"
    python3 -c 'import json,sys; d=json.loads(sys.argv[1]); assert d["w7_1_hwcap_mismatch_fallback_ok"] and d["w7_1_page16k_compat_ok"] and d["w7_1_fast_fp_fpcr_restored_ok"] and d["maps_scan_ok"] and d["aotx_wx_count"]==0 and d["total_wx_count"]==0, d' "$json"
    clean
    trap - EXIT
fi
