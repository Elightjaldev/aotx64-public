#!/usr/bin/env bash
# W7-2a 100% offline APK build, host sanitizer, ELF/G2 verification, and live RMX5051 runner.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../../.."
export CARGO_NET_OFFLINE=true LC_ALL=C.UTF-8

native=crates/runtime-core/native arm=target/native-arm64 work=target/w72a
stage=${AOTX_W62_STAGING_DIR:-$HOME/aotx64_staging/w62}
pkg=dev.aotx64.launcher apk="$work/aotx64-launcher-debug.apk"
mkdir -p "$arm" "$work"

mode=--apk screenshot_out=${AOTX_SCREENSHOT_OUT:-}
while [[ $# -gt 0 ]]; do
    case "$1" in
        --host-asan|--host-tsan|--apk|--live) mode="$1"; shift ;;
        --screenshot-out) screenshot_out="${2:-}"; shift 2 ;;
        *) echo "usage: $0 [--host-asan|--host-tsan|--apk|--live] [--screenshot-out PATH]" >&2; exit 2 ;;
    esac
done

find_sdk_root() {
    local d
    for d in "${ANDROID_HOME:-}" "${ANDROID_SDK_ROOT:-}" "$HOME/Android/Sdk" /opt/android-sdk; do
        [[ -n $d && -d $d/platforms && -d $d/build-tools ]] && { echo "$d"; return 0; }
    done
    echo "Missing Android SDK" >&2; return 1
}
find_ndk_bin() {
    local rev=26.3.11579264 ndk cand
    for ndk in "${ANDROID_NDK_HOME:-}" "${ANDROID_NDK_ROOT:-}" "${ANDROID_HOME:-$HOME/Android/Sdk}/ndk/$rev" \
               "${ANDROID_SDK_ROOT:-$HOME/Android/Sdk}/ndk/$rev" "$HOME/Android/Sdk/ndk/$rev" "/opt/android-sdk/ndk/$rev"; do
        cand="$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin"
        [[ -x $cand/clang ]] && grep -Fxq "Pkg.Revision = $rev" "$ndk/source.properties" 2>/dev/null && { echo "$cand"; return 0; }
    done
    echo "Missing Android NDK $rev" >&2; return 1
}
find_build_tools() {
    local v
    for v in 35.0.0 34.0.0; do
        [[ -x $1/build-tools/$v/aapt2 && -x $1/build-tools/$v/d8 && -x $1/build-tools/$v/zipalign && -x $1/build-tools/$v/apksigner ]] && { echo "$1/build-tools/$v"; return 0; }
    done
    echo "Missing Android SDK build-tools (35.0.0 or 34.0.0)" >&2; return 1
}
ensure_presets() {
    local pdir="$work/preset" cli=target/debug/recomp-cli
    mkdir -p "$pdir"
    [[ -f target/w52c/dx11_window_probe.exe ]] || bash "$native/build_w5_2c_runner.sh" --probe
    cp -f target/w52c/dx11_window_probe.exe "$pdir/dx11_window_probe.exe"
    cargo build -q --offline --locked -p cli
    "$cli" compile "$pdir/dx11_window_probe.exe" --compact-map --preserve-flags \
        --emit-hwcap-meta "$pdir/dx11_window_probe.aot.hwcap" -o "$pdir/dx11_window_probe.aot" --stats-json > "$pdir/base.stats.json"
    "$cli" verify-map "$pdir/dx11_window_probe.aot" --format json > "$pdir/base.verify.json"
    [[ -f target/w64/dx11_window_probe.pgo ]] || { echo "Missing target/w64/dx11_window_probe.pgo" >&2; exit 1; }
    "$cli" compile "$pdir/dx11_window_probe.exe" --compact-map --preserve-flags --pgo-profile target/w64/dx11_window_probe.pgo \
        --pdata-stack-opt --emit-hwcap-meta "$pdir/dx11_window_probe.pgo.aot.hwcap" -o "$pdir/dx11_window_probe.pgo.aot" --stats-json > "$pdir/pgo.stats.json"
    "$cli" verify-map "$pdir/dx11_window_probe.pgo.aot" --format json > "$pdir/pgo.verify.json"
}

common=(-std=gnu11 -Wall -Wextra -Werror -fvisibility=hidden -fPIC -ffunction-sections -fdata-sections -pthread)

# 1. Host ASan+UBSan+LSan or Host TSan path.
if [[ $mode == --host-* ]]; then
    [[ $mode == --host-asan ]] && san=address,undefined || san=thread
    out="$work/host-$san"; mkdir -p "$out"
    clang "${common[@]}" -O1 -g -fno-omit-frame-pointer -fsanitize="$san" -fno-sanitize-recover=all -I"$native" \
        "$native/w7_2a_host_test.c" "$native/w7_2a_launcher_jni.c" "$native/w7_1_platform.c" -ldl -o "$out/w7_2a_host_test"
    export ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 TSAN_OPTIONS=halt_on_error=1
    json=$("$out/w7_2a_host_test"); echo "$json"
    python3 -c 'import json,sys; d=json.loads(sys.argv[1]); t=d["telemetry"]; assert d["w7_2a_cache_ok"] and d["w7_2a_hwcap_sha256_mismatch_ok"] and d["w7_2a_surface_lifecycle_ok"] and t["maps_scan_ok"] and t["aotx_wx_count"]==0 and t["total_wx_count"]==0, d' "$json"
    exit 0
fi

# 2. Ensure core ARM64 runtime artifacts (aotx64ec.{so,dll}, libaotx_hodll64.so) and presets are fresh.
need_w62=0
for f in "$arm/aotx64ec.so" "$arm/aotx64ec.dll" "$arm/libaotx_hodll64.so"; do [[ -f $f ]] || need_w62=1; done
if (( !need_w62 )); then
    for src in w6_2_unixlib.c w6_2_unixlib.h w6_2_aotx64ec_dll.c w7_1_platform.c w7_1_platform.h w5_2_hodll64.c w5_2_hodll64.h w4_1_interp.c w4_2_vmem.c w4_2_mt.c; do
        [[ "$native/$src" -nt "$arm/aotx64ec.so" || "$native/$src" -nt "$arm/aotx64ec.dll" || "$native/$src" -nt "$arm/libaotx_hodll64.so" ]] && { need_w62=1; break; }
    done
fi
(( !need_w62 )) || bash "$native/build_w6_2_runner.sh" --arm64 > "$work/w62-build.log" 2>&1 || { tail -n 40 "$work/w62-build.log"; exit 1; }
ensure_presets

# 3. Compile Android ARM64 (API 29) JNI & surface bridge shared libraries.
sdk=$(find_sdk_root); android_jar="$sdk/platforms/android-35/android.jar"; [[ -f $android_jar ]] || { echo "Missing $android_jar" >&2; exit 1; }
bt=$(find_build_tools "$sdk"); ndk_bin=$(find_ndk_bin); cc="$ndk_bin/clang"
flags=(--target=aarch64-linux-android29 -ffixed-x18 -O2 "${common[@]}")
ldopts=(-Wl,-z,max-page-size=16384 -Wl,-z,noexecstack -Wl,-z,now -Wl,-z,defs -Wl,--gc-sections)

mkdir -p "$work/arm64"
"$cc" "${flags[@]}" -I"$native" -c "$native/w7_2a_launcher_jni.c" -o "$work/arm64/w7_2a_launcher_jni.o"
"$cc" "${flags[@]}" -I"$native" -c "$native/w7_1_platform.c" -o "$work/arm64/w7_1_platform.o"
"$cc" "${flags[@]}" "${ldopts[@]}" -shared -Wl,-soname,libaotx_launcher_jni.so "$work/arm64/w7_2a_launcher_jni.o" "$work/arm64/w7_1_platform.o" -ldl -o "$arm/libaotx_launcher_jni.so"
bridge_objs=() bridge_sos=()
if [[ -f "$native/w7_2a_surface_bridge.c" ]]; then
    "$cc" "${flags[@]}" -I"$native" -c "$native/w7_2a_surface_bridge.c" -o "$work/arm64/w7_2a_surface_bridge.o"
    "$cc" "${flags[@]}" "${ldopts[@]}" -shared -Wl,-soname,libaotx_surface_bridge.so "$work/arm64/w7_2a_surface_bridge.o" -ldl -o "$arm/libaotx_surface_bridge.so"
    bridge_objs+=("$work/arm64/w7_2a_surface_bridge.o"); bridge_sos+=("$arm/libaotx_surface_bridge.so")
fi

# 4. Strict ELF invariant audit + G2 --require-scan.
LC_ALL=C python3 - "$ndk_bin" "$arm/libaotx_launcher_jni.so" "${bridge_sos[@]}" "$arm/aotx64ec.so" "$arm/libaotx_hodll64.so" \
    --objs "$work/arm64/w7_2a_launcher_jni.o" "$work/arm64/w7_1_platform.o" "${bridge_objs[@]}" \
    "$arm"/w52b/*.o "$arm"/{w5_2_hodll64,w5_2_hodll64_trampoline,w5_2_hodll64_harness,w6_2_runner,w6_2_unixlib,w7_1_platform}.o <<'PY'
import re, subprocess, sys
ndk_bin, sep = sys.argv[1], sys.argv.index('--objs')
sos, objs = sys.argv[2:sep], sys.argv[sep+1:]
out = lambda *c: subprocess.check_output(c, text=True)
for path in sos:
    info = out('readelf', '-lWd', path)
    loads = [s.split() for s in info.splitlines() if s.strip().startswith('LOAD ')]
    stack = [s.split() for s in info.splitlines() if s.strip().startswith('GNU_STACK ')]
    assert loads and all(s[-1] == '0x4000' and not set('WE').issubset(''.join(s[6:-1])) for s in loads), (path, loads)
    assert len(stack) == 1 and stack[0][6:-1] == ['RW'], (path, stack)
    deps = set(re.findall(r'\(NEEDED\).*?\[(.*?)\]', info))
    assert deps and deps <= {'libc.so', 'libdl.so'}, (path, deps)
assert '__emutls_get_address' not in out('readelf', '-rW', *(sos + objs))
assert '__emutls_get_address' not in out(ndk_bin + '/llvm-objdump', '-dr', *(sos + objs))
jni_syms = [r.split()[-1] for r in out(ndk_bin + '/llvm-nm', '-D', '--defined-only', sos[0]).splitlines()]
assert any(s.startswith('Java_dev_aotx64_launcher_LauncherBridge_') for s in jni_syms), jni_syms
print(f'PASS W7-2a ELF: checked={len(sos)} sos + {len(objs)} objs, LOAD=0x4000, GNU_STACK=RW, NEEDED<=libc+libdl, emutls=0')
PY

scan=()
for p in "$work/arm64/w7_2a_launcher_jni.o" "$work/arm64/w7_1_platform.o" "${bridge_objs[@]}" \
         "$arm"/w52b/*.o "$arm"/{w5_2_hodll64,w5_2_hodll64_trampoline,w5_2_hodll64_harness,w6_2_runner,w6_2_unixlib,w7_1_platform}.o \
         "$arm/libaotx_launcher_jni.so" "${bridge_sos[@]}" "$arm/aotx64ec.so" "$arm/libaotx_hodll64.so"; do scan+=(--scan "$p"); done
bash scripts/gates/g2_abi_audit.sh --self-test --require-scan "${scan[@]}" | tee "$work/g2.log"

# 5. Compile pure-SDK Java sources -> classes.dex (100% offline, no Gradle).
ui_dir=android/w7_2a_launcher; rm -rf "$work/classes" "$work/dex"; mkdir -p "$work/classes" "$work/dex"
mapfile -t java_srcs < <(find "$ui_dir/src" -name '*.java' -type f | sort)
javac -Werror -source 11 -target 11 -encoding UTF-8 -Xlint:all -Xlint:-options -cp "$android_jar" -d "$work/classes" "${java_srcs[@]}"
mapfile -t class_files < <(find "$work/classes" -name '*.class' -type f | sort)
"$bt/d8" --min-api 29 --lib "$android_jar" --output "$work/dex" "${class_files[@]}"
[[ -f "$work/dex/classes.dex" ]] || { echo "d8 did not produce classes.dex" >&2; exit 1; }

# 6. Link manifest, build curated wine_runtime.zip (staging read-only), and assemble APK.
"$bt/aapt2" link --manifest "$ui_dir/AndroidManifest.xml" -I "$android_jar" -o "$work/base.apk"
python3 - "$stage/out" "$arm" "$work" "${bridge_sos[0]:-}" <<'PY'
import pathlib, subprocess, sys, zipfile
stage_out, arm, work = map(pathlib.Path, sys.argv[1:4])
bridge_so = pathlib.Path(sys.argv[4]) if sys.argv[4] else None
wine_out, dxvk_out = stage_out / 'wine', stage_out / 'dxvk'
w_win, w_unix = wine_out / 'lib/wine/aarch64-windows', wine_out / 'lib/wine/aarch64-unix'
assert w_win.is_dir() and w_unix.is_dir() and (dxvk_out / 'd3d11.dll').is_file()

curated_pe = set((
    'advapi32.dll advpack.dll apisetschema.dll atl100.dll avicap32.dll bcrypt.dll bcryptprimitives.dll '
    'cfgmgr32.dll cmd.exe colorcnv.dll combase.dll comctl32.dll comdlg32.dll coml2.dll compstui.dll '
    'concrt140.dll conhost.exe crypt32.dll cryptbase.dll cryptdlg.dll cryptnet.dll cryptui.dll '
    'd3dcompiler_47.dll dbghelp.dll devenum.dll dinput8.dll dnsapi.dll dsound.dll dwmapi.dll dwrite.dll '
    'explorer.exe gdi32.dll gdiplus.dll hid.dll hidclass.sys hidparse.sys ieframe.dll iexplore.exe '
    'imaadp32.acm imm32.dll iphlpapi.dll kernel32.dll kernelbase.dll l3codeca.acm l3codecx.ax localspl.dll '
    'mfasfsrcsnk.dll mfh264enc.dll mfmp4srcsnk.dll mfplat.dll mmdevapi.dll mountmgr.sys mp3dmod.dll mpr.dll '
    'msacm32.dll msadp32.acm msauddecmft.dll msdmo.dll msg711.acm msgsm32.acm msimg32.dll msisip.dll '
    'msmpeg2vdec.dll msvcp120.dll msvcp140.dll msvcr120.dll msvcrt.dll msvdsp.dll msvfw32.dll msvproc.dll '
    'ndis.sys netapi32.dll newdev.dll nsi.dll nsiproxy.sys ntdll.dll ntoskrnl.exe ole32.dll oleacc.dll '
    'oleaut32.dll openal32.dll opengl32.dll plugplay.exe powrprof.dll propsys.dll psapi.dll qcap.dll '
    'qedit.dll quartz.dll resampledmo.dll rpcrt4.dll rpcss.exe rsaenh.dll rtworkq.dll rundll32.exe '
    'sechost.dll services.exe setupapi.dll shcore.dll shell32.dll shlwapi.dll spoolss.dll start.exe '
    'svchost.exe ucrtbase.dll urlmon.dll user32.dll userenv.dll uxtheme.dll vcruntime140.dll '
    'vcruntime140_1.dll version.dll vidreszr.dll wevtsvc.dll win32u.dll windowscodecs.dll wineboot.exe '
    'winebth.sys winebus.sys winedevice.exe winedmo.dll winehid.sys wineps.drv winevulkan.dll winhttp.dll '
    'wininet.dll winmm.dll winprint.dll winspool.drv wintrust.dll wmvdecod.dll ws2_32.dll wsock32.dll '
    'wtsapi32.dll xaudio2_7.dll xinput1_3.dll xinput1_4.dll'
).split())

def wbytes(zf, arcname: str, data: bytes, comp: int):
    zi = zipfile.ZipInfo(arcname, date_time=(2024, 1, 1, 0, 0, 0))
    zi.compress_type, zi.external_attr = comp, 0o644 << 16
    zf.writestr(zi, data, compress_type=comp)
wfile = lambda zf, src, arc, comp: wbytes(zf, arc, src.read_bytes(), comp)

runtime_zip, aotx_dll = work / 'wine_runtime.zip', arm / 'aotx64ec.dll'
self_sh = pathlib.Path('crates/runtime-core/native/build_w7_2a_apk.sh')
if not runtime_zip.is_file() or max(aotx_dll.stat().st_mtime, self_sh.stat().st_mtime) > runtime_zip.stat().st_mtime:
    tmp_rt, count = work / 'wine_runtime.zip.tmp', 0
    with zipfile.ZipFile(tmp_rt, 'w', compression=zipfile.ZIP_DEFLATED, compresslevel=6) as z:
        for p in sorted(w_win.iterdir()):
            if p.is_file() and (p.name.lower() in curated_pe or p.name.lower().startswith(('api-ms-', 'ext-ms-'))):
                wfile(z, p, f'wine/lib/wine/aarch64-windows/{p.name}', zipfile.ZIP_DEFLATED); count += 1
        wfile(z, aotx_dll, 'wine/lib/wine/aarch64-windows/aotx64ec.dll', zipfile.ZIP_DEFLATED)
        wfile(z, dxvk_out / 'd3d11.dll', 'dxvk/d3d11.dll', zipfile.ZIP_DEFLATED)
        wfile(z, dxvk_out / 'dxgi.dll', 'dxvk/dxgi.dll', zipfile.ZIP_DEFLATED)
        share_wine = wine_out / 'share/wine'
        winf = (share_wine / 'wine.inf').read_text(encoding='utf-8')
        winf = (winf.replace('RegisterDlls=RegisterDllsSection', ';RegisterDlls=RegisterDllsSection')
                    .replace('CopyFiles=ColorFiles,EtcFiles,InfFiles,NlsFiles,SortFiles,WinmdFiles', 'CopyFiles=NlsFiles,SortFiles')
                    .replace('CopyFiles=NlsFiles,WinmdFiles', 'CopyFiles=NlsFiles')
                    .replace('[Misc]\n', '[Misc]\nHKCU,Software\\Wine\\Drivers,"Graphics",,"null"\n', 1))
        wbytes(z, 'wine/share/wine/wine.inf', winf.encode('utf-8'), zipfile.ZIP_DEFLATED)
        wbytes(z, 'prefix/user.reg', ('WINE REGISTRY Version 2\n;; All keys relative to \\\\User\\\\S-1-5-21-0-0-0-1000\n#arch=win64\n\n[Software\\\\Wine\\\\Drivers] 1704067200\n"Graphics"="null"\n').encode('utf-8'), zipfile.ZIP_DEFLATED)
        for sub in ('nls', 'fonts'):
            for p in sorted((share_wine / sub).iterdir()):
                if p.is_file(): wfile(z, p, f'wine/share/wine/{sub}/{p.name}', zipfile.ZIP_DEFLATED)
    tmp_rt.replace(runtime_zip)
    print(f'Built wine_runtime.zip: {count} Wine PEs + aotx64ec.dll + DXVK + NLS/fonts ({runtime_zip.stat().st_size/1048576:.2f} MiB)')

native_libs = [
    ('libaotx_launcher_jni.so', arm / 'libaotx_launcher_jni.so'),
    ('libaotx_hodll64.so', arm / 'libaotx_hodll64.so'), ('libaotx64ec.so', arm / 'aotx64ec.so'),
    ('aotx64ec.so', arm / 'aotx64ec.so'), ('libandroid-shmem.so', wine_out / 'lib/libandroid-shmem.so'),
    ('libfreetype.so', wine_out / 'lib/libfreetype.so'), ('libwine_bin.so', w_unix / 'wine'),
    ('libwine_preloader.so', w_unix / 'wine-preloader'), ('libwine_wineserver.so', wine_out / 'bin/wineserver'),
]
if bridge_so and bridge_so.is_file(): native_libs.insert(1, ('libaotx_surface_bridge.so', bridge_so))
native_libs += [(f'libwine_unix_{p.name}', p) for p in sorted(w_unix.iterdir()) if p.is_file() and p.suffix == '.so']
for name, src in native_libs:
    assert src.is_file(), f'Missing native lib: {src}'
    loads = [l.split() for l in subprocess.check_output(['readelf', '-lW', str(src)], text=True).splitlines() if l.strip().startswith('LOAD ')]
    assert loads and all(s[-1] == '0x4000' and not set('WE').issubset(''.join(s[6:-1])) for s in loads), (name, loads)

assembled = work / 'assembled.apk'
assembled.write_bytes((work / 'base.apk').read_bytes())
with zipfile.ZipFile(assembled, 'a') as z:
    wfile(z, work / 'dex/classes.dex', 'classes.dex', zipfile.ZIP_DEFLATED)
    for p in sorted((work / 'preset').iterdir()):
        if p.is_file() and p.name.startswith('dx11_window_probe.') and not p.name.endswith('.json'):
            wfile(z, p, f'assets/preset/{p.name}', zipfile.ZIP_DEFLATED)
    wfile(z, runtime_zip, 'assets/wine_runtime.zip', zipfile.ZIP_STORED)
    for name, src in native_libs: wfile(z, src, f'lib/arm64-v8a/{name}', zipfile.ZIP_STORED)
print(f'Assembled APK: {len(native_libs)} arm64-v8a native libs, size={assembled.stat().st_size/1048576:.2f} MiB')
PY

# 7. 16 KiB page zipalign + local debug keystore signing + strict verification.
"$bt/zipalign" -f -P 16 4 "$work/assembled.apk" "$work/aligned.apk"
keystore="$work/debug.keystore"
[[ -f $keystore ]] || keytool -genkeypair -keystore "$keystore" -storetype PKCS12 -storepass aotx64debug -keypass aotx64debug \
    -alias aotxdebug -dname 'CN=aotx64 local debug,O=aotx64' -keyalg RSA -keysize 2048 -validity 3650 >&2
"$bt/apksigner" sign --ks "$keystore" --ks-key-alias aotxdebug --ks-pass pass:aotx64debug --key-pass pass:aotx64debug --out "$apk" "$work/aligned.apk"
"$bt/zipalign" -c -P 16 4 "$apk"
"$bt/apksigner" verify --verbose "$apk" | tee "$work/apksigner.verify.log"
sha256sum "$apk"; echo "PASS APK built and verified: $apk"
[[ $mode == --live ]] || exit 0

# 8. Live RMX5051 untrusted_app verification with mandatory cleanup trap.
dev=(adb); [[ -z ${ANDROID_SERIAL:-} ]] || dev+=(-s "$ANDROID_SERIAL")
[[ $("${dev[@]}" shell getprop ro.product.model | tr -d '\r') == RMX5051 ]] || { echo "Expected RMX5051" >&2; exit 1; }

installed=0 logcat_pid=''
cleanup() {
    local rc=$? ws tmp_left
    trap - EXIT
    [[ -z $logcat_pid ]] || { kill "$logcat_pid" >/dev/null 2>&1 || true; wait "$logcat_pid" >/dev/null 2>&1 || true; logcat_pid=''; }
    if (( installed )); then
        "${dev[@]}" shell am broadcast -a "$pkg.ACTION_CONTROL" -p "$pkg" --es cmd stop >/dev/null 2>&1 || true
        sleep 0.5; "${dev[@]}" shell am force-stop "$pkg" >/dev/null 2>&1 || true; sleep 0.5
        "${dev[@]}" uninstall "$pkg" >&2 || rc=1
        [[ -z $("${dev[@]}" shell pm path "$pkg" | tr -d '\r') ]] || { echo "CLEANUP FAIL: $pkg still installed" >&2; rc=1; }
    fi
    ws=$("${dev[@]}" shell "ps -A -o PID,NAME,ARGS | grep -E 'wineserver|libwine_wineser' | grep -v grep || true" | tr -d '\r')
    [[ -z $ws ]] || { echo "CLEANUP FAIL: lingering wineserver: $ws" >&2; rc=1; }
    tmp_left=$("${dev[@]}" shell "find /data/local/tmp -maxdepth 1 -name 'aotx_*' -print 2>/dev/null || true" | tr -d '\r')
    [[ -z $tmp_left ]] || { echo "CLEANUP FAIL: lingering /data/local/tmp/aotx_*: $tmp_left" >&2; rc=1; }
    echo "CLEANUP VERIFIED (rc=$rc): pm_path=empty wineserver=0 aotx_tmp=0" >&2
    exit "$rc"
}
trap cleanup EXIT

"${dev[@]}" install -r --no-incremental "$apk" >&2; installed=1
"${dev[@]}" shell input keyevent KEYCODE_WAKEUP >/dev/null 2>&1 || true
since=$("${dev[@]}" shell 'date +"%m-%d %H:%M:%S.%3N"' | tr -d '\r'); : > "$work/live_logcat.log"
"${dev[@]}" logcat -T "$since" -v time 'AOTX_W7_2A:V' 'AndroidRuntime:E' 'DEBUG:I' 'auditd:I' '*:S' >> "$work/live_logcat.log" 2>&1 &
logcat_pid=$!

launch() {
    "${dev[@]}" shell am start -W --activity-single-top -n "$pkg/.MainActivity" --es aotx.preset dx11_window_probe >&2
}
control() { "${dev[@]}" shell am broadcast -a "$pkg.ACTION_CONTROL" -p "$pkg" --es cmd "$@" >/dev/null; }
app_pid() { "${dev[@]}" shell pidof "$pkg" | tr -d '\r'; }
stop_and_wait() {
    [[ -n $app_uid ]] || return 1
    control stop
    for ((k=0;k<60;k++)); do
        sleep 0.2
        if [[ $(grep -c 'session_stopped' "$work/live_logcat.log" || :) -ge $1 ]]; then
            processes=$("${dev[@]}" shell ps -A | tr -d '\r')
            if ! grep -E "^$app_uid +.*(wineserver|libwine_|dx11_window_probe)" <<< "$processes"; then
                [[ $(app_pid) == "$first_pid" ]] || return 1
                echo "PASS normal stop $1 PID=$first_pid, no Wine before uninstall"; return 0
            fi
        fi
    done
    echo "FAIL session $1 teardown" >&2; return 1
}
launch
first_pid=$(app_pid); [[ $first_pid =~ ^[0-9]+$ ]]
rendered=0 ps_z_snap='' app_uid=''
for ((i=0; i<90; ++i)); do
    "${dev[@]}" shell am broadcast -a "$pkg.ACTION_CONTROL" -p "$pkg" --es cmd telemetry >/dev/null 2>&1 || true
    sleep 0.5
    [[ -n $app_uid ]] || app_uid=$("${dev[@]}" shell "ps -A | grep -F '$pkg' | head -n 1" | awk '{print $1}' | tr -d '\r')
    cur_ps=$("${dev[@]}" shell ps -A -Z | tr -d '\r' | awk -v u="$app_uid" '$2==u')
    [[ -z $cur_ps ]] || ps_z_snap="$cur_ps"
    if grep -F 'Session failed:' "$work/live_logcat.log"; then exit 1; fi
    last_json=$(grep -F '"frames_presented"' "$work/live_logcat.log" | tail -n 1 || true)
    if [[ -n $last_json ]]; then
        last_json="{${last_json#*\{}"
        read -r frames is_run ec < <(python3 -c 'import json,sys; d=json.loads(sys.argv[1]); print(d.get("frames_presented",0), int(bool(d.get("running",False))), d.get("exit_code",-1))' "$last_json" 2>/dev/null || echo "0 1 -1")
        if (( frames >= 10 )); then rendered=1; break; fi
        if (( !is_run && ec >= 0 && frames == 0 && i >= 6 )); then echo "Early Wine exit (exit_code=$ec)" >&2; break; fi
    fi
done

sc_path="$work/live_screencap.png"; "${dev[@]}" exec-out screencap -p > "$sc_path"
[[ -z $screenshot_out ]] || { mkdir -p "$(dirname "$screenshot_out")"; cp -f "$sc_path" "$screenshot_out"; }

# Exercise REAL Android surface resize -> ResizeBuffers + onPause -> onResume lifecycle.
control resize --ei width 1280 --ei height 720
sleep 1.2; control telemetry; sleep 0.4
"${dev[@]}" shell input keyevent KEYCODE_HOME >/dev/null; sleep 1.5
launch
sleep 1.5; control telemetry; sleep 0.8
stop_and_wait 1
launch
[[ $(app_pid) == "$first_pid" ]]
for ((i=0;i<60;i++)); do
    control telemetry; sleep 0.3
    if grep -E '"frames_presented":[1-9][0-9]*,.*"session":2,"paused":false' "$work/live_logcat.log" >/dev/null; then break; fi
done
sleep 0.5; control telemetry; sleep 0.3
stop_and_wait 2
[[ -z $logcat_pid ]] || { kill "$logcat_pid" >/dev/null 2>&1 || true; wait "$logcat_pid" >/dev/null 2>&1 || true; logcat_pid=''; }
printf '%s\n' "$ps_z_snap" > "$work/live_ps_z.txt"

python3 - "$work" "$sc_path" "$rendered" "$first_pid" <<'PY'
import json, pathlib, re, sys
from PIL import Image
work, sc_path, rendered = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2]), int(sys.argv[3])
log_txt = (work / 'live_logcat.log').read_text(errors='replace')
ps_z = (work / 'live_ps_z.txt').read_text(errors='replace')
tel_records = []
for line in log_txt.splitlines():
    idx = line.find('{')
    if idx < 0: continue
    try: obj = json.loads(line[idx:])
    except ValueError: continue
    if isinstance(obj, dict) and 'frames_presented' in obj and 'maps_scan_ok' in obj: tel_records.append(obj)
assert tel_records, f'No telemetry JSON in live_logcat.log\n{log_txt[-2000:]}'
def rendered_session(seq):
    return [t for t in tel_records if t.get('session')==seq and t['frames_presented']>0 and not t['paused']]
first, second = rendered_session(1), rendered_session(2)
assert first and second and rendered, 'Missing rendered session'
tel = next(t for t in reversed(first) if t['resume_count'] >= 1 and t['pause_count']==t['resume_count'])
r = second[0]
assert r['pid']==tel['pid']==int(sys.argv[4]) and r['pause_count']==r['resume_count']==0
assert r['running'] and r['child_pid']>0 and r['child_pid']!=tel['child_pid']
assert r['maps_scan_ok'] and r['aotx_wx_count']==r['total_wx_count']==0
assert tel['wine_telemetry_valid'] and tel['wine_maps_scan_ok'] and tel['wine_total_wx_count']==0
tel['relaunch_same_pid_ok']=True
tel['relaunch']={k:r[k] for k in ('session','pid','child_pid','frames_presented','pause_count','resume_count','paused','maps_scan_ok','total_wx_count','aotx_wx_count','cache_hit','wine_maps_scan_ok','wine_total_wx_count')}

app_lines = [l for l in ps_z.splitlines() if 'dev.aotx64.launcher' in l]
wine_lines = [l for l in ps_z.splitlines() if any(k in l for k in ('libwine_', 'wineserver', 'dx11_window_probe')) or l.endswith(' wine')]
selinux_ok = bool(app_lines) and all(l.startswith('u:r:untrusted_app') for l in app_lines + wine_lines)

img = Image.open(sc_path).convert('RGB'); w, h = img.size
step = max(1, min(w, h) // 160); navy = red = green = blue = nonblack = total = 0
for y in range(int(h * 0.2), int(h * 0.85), step):
    for x in range(int(w * 0.2), int(w * 0.8), step):
        r, g, b = img.getpixel((x, y)); total += 1
        if r + g + b > 15: nonblack += 1
        if r <= 20 and g <= 28 and 15 <= b <= 65 and b > r: navy += 1
        if r >= 120 and r > g + 30 and r > b + 30: red += 1
        if g >= 120 and g > r + 25 and g > b + 20: green += 1
        if b >= 120 and b > r + 30: blue += 1
screencap_ok = (nonblack > total * 0.25 and (red + green + blue) >= 20 and navy >= 20)
fatal_crash = bool(re.search(r'FATAL EXCEPTION|Fatal signal 11|Fatal signal 6', log_txt))
avc_denials = [l for l in log_txt.splitlines() if 'avc: denied' in l and 'untrusted_app' in l]

tel['live_verification'] = dict(
    rendered_before_lifecycle=bool(rendered), selinux_untrusted_app_ok=selinux_ok,
    ps_z_app=app_lines, ps_z_wine=wine_lines, screencap_path=str(sc_path), screencap_size=[w, h],
    screencap_ok=screencap_ok, screencap_stats=dict(total=total, nonblack=nonblack, navy=navy, red=red, green=green, blue=blue),
    fatal_crash=fatal_crash, avc_denial_count=len(avc_denials),
)
(work / 'live_telemetry.json').write_text(json.dumps(tel, indent=2) + '\n')
print(json.dumps(tel, indent=2))
assert not fatal_crash and not avc_denials and wine_lines and selinux_ok and screencap_ok, tel['live_verification']
assert tel.get('maps_scan_ok') is True and tel.get('aotx_wx_count') == 0 and tel.get('total_wx_count') == 0, tel
assert tel.get('resize_buffers_ok') is True and tel.get('resize_count', 0) >= 1, tel
assert tel.get('pause_count', 0) >= 1 and tel.get('resume_count', 0) >= 1 and tel.get('frames_presented', 0) > 0, tel
assert tel.get('aot_hits', 0) > 0 and tel.get('p50_ms', 0) > 0 and tel.get('p99_ms', 0) >= tel.get('p50_ms', 0) and tel.get('avg_ms', 0) > 0 and tel.get('rss_mb', 0) > 0, tel
print('PASS LIVE RMX5051 W7-2a untrusted_app verification!')
PY

cleanup
