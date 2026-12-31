#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
work=$(mktemp -d)
remote=/data/local/tmp/aotx_rt_smoke
cleanup_device=0
cleanup() {
    local rc=$?
    if (( cleanup_device )); then
        adb -s "$serial" shell rm -f "$remote" || rc=1
    fi
    rm -rf -- "$work"
    exit "$rc"
}
trap cleanup EXIT

bash crates/runtime-core/native/build_native.sh
out=target/native-arm64
artifacts=("$out"/{rt_memfd.o,rt_sig.o,rt_trampoline.o,libaotx_rt.a,rt_smoke.o})
args=()
for obj in "${artifacts[@]}"; do args+=(--scan "$obj"); done
bash scripts/gates/g2_abi_audit.sh "${args[@]}" 2>&1 | tee "$work/g2.log"
for obj in "${artifacts[@]}"; do
    if ! grep -Fq "PASS x18: $obj (" "$work/g2.log"; then
        echo "FAIL G7 mandatory G2 scan missing: $obj" >&2
        exit 1
    fi
done
# The final link also includes NDK startup/PLT code outside the audited objects.
if bash scripts/gates/g2_abi_audit.sh --scan "$out/rt_smoke" >"$work/linked.log" 2>&1 &&
   grep -F "PASS x18: $out/rt_smoke (" "$work/linked.log"; then
    :
else
    echo 'WARN G7 linked rt_smoke diagnostic (includes NDK CRT/PLT; own objects passed):' >&2
    tail -10 "$work/linked.log" >&2
fi

skip() { echo 'SKIP G7 device run: no_android_device'; exit 0; }
command -v adb >/dev/null || skip
adb devices -l > "$work/devices"
serial=''
while read -r candidate state _; do
    [[ $state == device ]] || continue
    [[ -z ${ANDROID_SERIAL:-} || $candidate == "$ANDROID_SERIAL" ]] || continue
    abis=$(adb -s "$candidate" shell getprop ro.product.cpu.abilist)
    if [[ ,${abis%$'\r'}, == *,arm64-v8a,* ]]; then
        serial=$candidate
        break
    fi
done < "$work/devices"
[[ -n $serial ]] || skip
if ! adb -s "$serial" shell "test ! -e $remote && test ! -L $remote"; then
    echo "FAIL G7: refusing to overwrite $remote" >&2
    exit 1
fi
cleanup_device=1
adb -s "$serial" push "$out/rt_smoke" "$remote"
adb -s "$serial" shell chmod 700 "$remote"
adb -s "$serial" shell "$remote" | tee "$work/result.json"
python3 - "$work/result.json" <<'PY'
import json, sys
with open(sys.argv[1], encoding='utf-8') as src:
    data = json.load(src)
page = data.get('page_size')
if page not in (4096, 16384):
    sys.exit(f'FAIL G7 page_size: {page}')
expected = dict(page_aligned_arena_size=page*2, dual_map=1, rc_42=42, rc_99=99,
                rwxp_count=0, signal_rc=0, caught=1, signo=11, ran_on_altstack=1,
                fault_addr=0, has_fpsimd=1, neon_ok=1, save_ctx_ok=1)
for field, value in expected.items():
    if data.get(field) != value:
        sys.exit(f'FAIL G7 {field}: expected {value}, got {data.get(field)}')
if not data['pc'] or not data['sp'] or data['sp'] % 16 or data['has_esr'] not in (0, 1):
    sys.exit('FAIL G7 invalid signal context')
if any(type(data.get(k)) is not int for k in ('esr', 'pstate')):
    sys.exit('FAIL G7 missing signal diagnostics')
print('PASS G7 device run')
PY
