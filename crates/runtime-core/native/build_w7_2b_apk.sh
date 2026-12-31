#!/usr/bin/env bash
# W7-2b 100% offline shader compile, APK build, host ASan/TSan, ELF/G2 audit, and live RMX5051 runner.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../../.."
export CARGO_NET_OFFLINE=true LC_ALL=C.UTF-8

native=crates/runtime-core/native arm=target/native-arm64 work=target/w72b
stage=${AOTX_W62_STAGING_DIR:-$HOME/aotx64_staging/w62}
pkg=dev.aotx64.launcher apk="$work/aotx64-launcher-debug.apk"
mkdir -p "$arm" "$work"

mode=--apk
while [[ $# -gt 0 ]]; do case "$1" in --host-asan|--host-tsan|--apk|--live) mode="$1"; shift ;; *) echo "usage: $0 [--host-asan|--host-tsan|--apk|--live]" >&2; exit 2 ;; esac; done

find_sdk_root() { for d in "${ANDROID_HOME:-}" "${ANDROID_SDK_ROOT:-}" "$HOME/Android/Sdk" /opt/android-sdk; do [[ -n $d && -d $d/platforms && -d $d/build-tools ]] && { echo "$d"; return 0; }; done; echo "Missing Android SDK" >&2; return 1; }
find_ndk_bin() { local rev=26.3.11579264; for ndk in "${ANDROID_NDK_HOME:-}" "${ANDROID_NDK_ROOT:-}" "${ANDROID_HOME:-$HOME/Android/Sdk}/ndk/$rev" "${ANDROID_SDK_ROOT:-$HOME/Android/Sdk}/ndk/$rev" "$HOME/Android/Sdk/ndk/$rev" "/opt/android-sdk/ndk/$rev"; do [[ -x $ndk/toolchains/llvm/prebuilt/linux-x86_64/bin/clang ]] && grep -Fxq "Pkg.Revision = $rev" "$ndk/source.properties" 2>/dev/null && { echo "$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin"; return 0; }; done; echo "Missing Android NDK $rev" >&2; return 1; }
find_build_tools() { for v in 35.0.0 34.0.0; do [[ -x $1/build-tools/$v/aapt2 && -x $1/build-tools/$v/d8 && -x $1/build-tools/$v/zipalign && -x $1/build-tools/$v/apksigner ]] && { echo "$1/build-tools/$v"; return 0; }; done; echo "Missing Android SDK build-tools" >&2; return 1; }
compile_shaders() {
    python3 - "$native/shaders" "$work/spv" "$work/w7_2b_shaders_spv.h" <<'PY'
import pathlib, shutil, struct, subprocess, sys
sdir, odir, hdr = map(pathlib.Path, sys.argv[1:4])
odir.mkdir(parents=True, exist_ok=True)
tool = shutil.which('glslc') or shutil.which('glslangValidator')
assert tool, 'Missing glslc or glslangValidator'
pairs = [('w7_2b_fullscreen.vert','vert'), ('w7_2b_bilinear.frag','bilinear'), ('w7_2b_sgsr1.frag','sgsr1'),
         ('w7_2b_sgsr1_hq.frag','sgsr1_hq'), ('w7_2b_nis.frag','nis'), ('w7_2b_integer.frag','integer')]
out = ['/* Auto-generated offline SPIR-V header (target/w72b only, NEVER commit). */',
       '#ifndef AOTX_W7_2B_SHADERS_SPV_H', '#define AOTX_W7_2B_SHADERS_SPV_H', '#include <stddef.h>', '#include <stdint.h>']
for fn, name in pairs:
    src, spv = sdir / fn, odir / f'{name}.spv'
    assert src.is_file(), f'Missing shader: {src}'
    cmd = [tool, '--target-env=vulkan1.0', '-O', str(src), '-o', str(spv)] if tool.endswith('glslc') else [tool, '-V', '--target-env', 'vulkan1.0', str(src), '-o', str(spv)]
    subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL)
    raw = spv.read_bytes(); assert raw and len(raw) % 4 == 0
    words = struct.unpack(f'<{len(raw)//4}I', raw); assert words[0] == 0x07230203
    out.append(f'static const uint32_t k_w72b_spv_{name}[{len(words)}] = {{')
    out += ['    ' + ', '.join(f'0x{w:08x}u' for w in words[i:i+8]) + ',' for i in range(0, len(words), 8)]
    out += ['};', f'#define K_W72B_SPV_{name.upper()}_BYTES sizeof(k_w72b_spv_{name})']
out.append('#endif')
hdr.write_text('\n'.join(out) + '\n', encoding='utf-8')
print(f'Compiled 6 GLSL shaders -> {hdr}')
PY
}
ensure_presets() {
    local pdir="$work/preset" cli=target/debug/recomp-cli; mkdir -p "$pdir"
    [[ -f target/w52c/dx11_window_probe.exe ]] || bash "$native/build_w5_2c_runner.sh" --probe
    cp -f target/w52c/dx11_window_probe.exe "$pdir/dx11_window_probe.exe"
    cargo build -q --offline --locked -p cli
    "$cli" compile "$pdir/dx11_window_probe.exe" --compact-map --preserve-flags --emit-hwcap-meta "$pdir/dx11_window_probe.aot.hwcap" -o "$pdir/dx11_window_probe.aot" --stats-json > "$pdir/base.stats.json"
    "$cli" verify-map "$pdir/dx11_window_probe.aot" --format json > "$pdir/base.verify.json"
    [[ -f target/w64/dx11_window_probe.pgo ]] || { echo "Missing target/w64/dx11_window_probe.pgo" >&2; exit 1; }
    "$cli" compile "$pdir/dx11_window_probe.exe" --compact-map --preserve-flags --pgo-profile target/w64/dx11_window_probe.pgo --pdata-stack-opt --emit-hwcap-meta "$pdir/dx11_window_probe.pgo.aot.hwcap" -o "$pdir/dx11_window_probe.pgo.aot" --stats-json > "$pdir/pgo.stats.json"
    "$cli" verify-map "$pdir/dx11_window_probe.pgo.aot" --format json > "$pdir/pgo.verify.json"
}

common=(-std=gnu11 -Wall -Wextra -Werror -fvisibility=hidden -fPIC -ffunction-sections -fdata-sections -pthread)
jni_srcs=(w7_2a_launcher_jni w7_1_platform w7_2b_audio w7_2b_driver w7_2b_upscaler w7_2b_input w7_2b_metrics)

# 1. Host ASan+UBSan+LSan or Host TSan path.
if [[ $mode == --host-* ]]; then
    [[ $mode == --host-asan ]] && san=address,undefined || san=thread
    out="$work/host-$san"; mkdir -p "$out"
    compile_shaders
    cfiles=("$native/w7_2a_surface_bridge.c"); for s in "${jni_srcs[@]}"; do [[ $s == w7_2b_upscaler ]] || cfiles+=("$native/$s.c"); done
    host_flags=("${common[@]}" -O1 -g -fno-omit-frame-pointer -fsanitize="$san" -fno-sanitize-recover=all -I"$native")
    clang "${host_flags[@]}" -I"$work" -idirafter "$(find_ndk_bin)/../sysroot/usr/include" \
        "$native/w7_2b_host_test.c" "${cfiles[@]}" -ldl -lm -o "$out/w7_2b_host_test"
    export ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 TSAN_OPTIONS=halt_on_error=1
    clang "${host_flags[@]}" "$native/w7_2a_host_test.c" "${cfiles[@]}" "$native/w7_2b_upscaler.c" -ldl -lm -o "$out/w7_2a_host_test"
    python3 -c 'import os,sys; os.closerange(3,4096); os.execv(sys.argv[1],sys.argv[1:])' "$out/w7_2a_host_test" > "$out/w72a.json"
    json=$("$out/w7_2b_host_test"); echo "$json"
    python3 -c 'import json,sys; d=json.loads(sys.argv[1]); t=d["telemetry"]; req=("w7_2b_input_drain_ok","w7_2b_input_shm_seqlock_ok","w7_2b_audio_shm_pcm_ok","w7_2b_audio_reconnect_ok","w7_2b_upscaler_fence_guard_ok","w7_2b_upscaler_swapchain_recovery_ok","w7_2b_driver_window_reinit_ok","w7_2b_audio_ring_ok","w7_2b_driver_fallback_ok","w7_2b_input_ok","w7_2b_metrics_ok","w7_2a_cache_ok","w7_2a_hwcap_sha256_mismatch_ok","w7_2a_surface_lifecycle_ok"); assert all(d.get(k) is True for k in req) and t["maps_scan_ok"] and t["aotx_wx_count"]==0 and t["total_wx_count"]==0, d' "$json"
    exit 0
fi

# 2. Shaders, ARM64 runtime core, and presets.
compile_shaders
need_w62=0; for f in "$arm/aotx64ec.so" "$arm/aotx64ec.dll" "$arm/libaotx_hodll64.so"; do [[ -f $f ]] || need_w62=1; done
if (( !need_w62 )); then for src in w6_2_unixlib.c w6_2_unixlib.h w6_2_aotx64ec_dll.c w7_1_platform.c w7_1_platform.h w5_2_hodll64.c w5_2_hodll64.h w4_1_interp.c w4_2_vmem.c w4_2_mt.c; do [[ "$native/$src" -nt "$arm/aotx64ec.so" || "$native/$src" -nt "$arm/aotx64ec.dll" || "$native/$src" -nt "$arm/libaotx_hodll64.so" ]] && { need_w62=1; break; }; done; fi
(( !need_w62 )) || bash "$native/build_w6_2_runner.sh" --arm64 > "$work/w62-build.log" 2>&1 || { tail -n 40 "$work/w62-build.log"; exit 1; }
ensure_presets

# 3. Compile Android ARM64 (API 29) JNI & surface bridge shared libraries.
sdk=$(find_sdk_root); android_jar="$sdk/platforms/android-35/android.jar"; [[ -f $android_jar ]] || { echo "Missing $android_jar" >&2; exit 1; }
bt=$(find_build_tools "$sdk"); ndk_bin=$(find_ndk_bin); cc="$ndk_bin/clang"
flags=(--target=aarch64-linux-android29 -ffixed-x18 -O2 "${common[@]}")
ldopts=(-Wl,-z,max-page-size=16384 -Wl,-z,noexecstack -Wl,-z,now -Wl,-z,defs -Wl,--gc-sections)
mkdir -p "$work/arm64"; jni_objs=()
for s in "${jni_srcs[@]}"; do "$cc" "${flags[@]}" -I"$native" -I"$work" -c "$native/$s.c" -o "$work/arm64/$s.o"; jni_objs+=("$work/arm64/$s.o"); done
"$cc" "${flags[@]}" "${ldopts[@]}" -shared -Wl,-soname,libaotx_launcher_jni.so "${jni_objs[@]}" -ldl -o "$arm/libaotx_launcher_jni.so"
"$cc" "${flags[@]}" -I"$native" -c "$native/w7_2a_surface_bridge.c" -o "$work/arm64/w7_2a_surface_bridge.o"
"$cc" "${flags[@]}" "${ldopts[@]}" -shared -Wl,-soname,libaotx_surface_bridge.so "$work/arm64/w7_2a_surface_bridge.o" -ldl -o "$arm/libaotx_surface_bridge.so"

# 4. Strict ELF invariant audit + G2 --require-scan.
LC_ALL=C python3 - "$ndk_bin" "$arm/libaotx_launcher_jni.so" "$arm/libaotx_surface_bridge.so" "$arm/aotx64ec.so" "$arm/libaotx_hodll64.so" \
    --objs "${jni_objs[@]}" "$work/arm64/w7_2a_surface_bridge.o" "$arm"/w52b/*.o \
    "$arm"/{w5_2_hodll64,w5_2_hodll64_trampoline,w5_2_hodll64_harness,w6_2_runner,w6_2_unixlib,w7_1_platform}.o <<'PY'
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
syms = {r.split()[-1] for r in out(ndk_bin + '/llvm-nm', '-D', '--defined-only', sos[0]).splitlines()}
for m in ('nativeSetUpscalerConfig','nativeConfigureVulkanDriver','nativeRunDriverFallbackSelfTest','nativeIpcSelfTest','nativeAudioSelfTest','nativeSendMouseEvent','nativeSendKeyEvent','nativeSendGamepadState','nativeSetInputPreset','nativeGetMetricsSnapshot'):
    assert f'Java_dev_aotx64_launcher_LauncherBridge_{m}' in syms, f'Missing JNI: {m}'
print(f'PASS W7-2b ELF: {len(sos)} sos + {len(objs)} objs, LOAD=0x4000, GNU_STACK=RW, NEEDED<=libc+libdl, emutls=0')
PY
scan=()
for p in "${jni_objs[@]}" "$work/arm64/w7_2a_surface_bridge.o" "$arm"/w52b/*.o \
         "$arm"/{w5_2_hodll64,w5_2_hodll64_trampoline,w5_2_hodll64_harness,w6_2_runner,w6_2_unixlib,w7_1_platform}.o \
         "$arm/libaotx_launcher_jni.so" "$arm/libaotx_surface_bridge.so" "$arm/aotx64ec.so" "$arm/libaotx_hodll64.so"; do scan+=(--scan "$p"); done
bash scripts/gates/g2_abi_audit.sh --self-test --require-scan "${scan[@]}" | tee "$work/g2.log"

# 5. Compile pure-SDK Java -> classes.dex, link manifest, assemble, align & sign APK.
ui_dir=android/w7_2a_launcher; rm -rf "$work/classes" "$work/dex"; mkdir -p "$work/classes" "$work/dex"
mapfile -t java_srcs < <(find "$ui_dir/src" -name '*.java' -type f | sort)
javac -Werror -source 11 -target 11 -encoding UTF-8 -Xlint:all -Xlint:-options -cp "$android_jar" -d "$work/classes" "${java_srcs[@]}"
mapfile -t class_files < <(find "$work/classes" -name '*.class' -type f | sort)
"$bt/d8" --min-api 29 --lib "$android_jar" --output "$work/dex" "${class_files[@]}"
"$bt/aapt2" link --manifest "$ui_dir/AndroidManifest.xml" -I "$android_jar" -o "$work/base.apk"
python3 - "$stage/out" "$arm" "$work" "$arm/libaotx_surface_bridge.so" <<'PY'
import pathlib, subprocess, sys, zipfile
stage_out, arm, work, bridge_so = map(pathlib.Path, sys.argv[1:5])
wine_out, dxvk_out = stage_out / 'wine', stage_out / 'dxvk'
w_win, w_unix = wine_out / 'lib/wine/aarch64-windows', wine_out / 'lib/wine/aarch64-unix'
curated = set('advapi32.dll advpack.dll apisetschema.dll atl100.dll avicap32.dll bcrypt.dll bcryptprimitives.dll cfgmgr32.dll cmd.exe colorcnv.dll combase.dll comctl32.dll comdlg32.dll coml2.dll compstui.dll concrt140.dll conhost.exe crypt32.dll cryptbase.dll cryptdlg.dll cryptnet.dll cryptui.dll d3dcompiler_47.dll dbghelp.dll devenum.dll dinput8.dll dnsapi.dll dsound.dll dwmapi.dll dwrite.dll explorer.exe gdi32.dll gdiplus.dll hid.dll hidclass.sys hidparse.sys ieframe.dll iexplore.exe imaadp32.acm imm32.dll iphlpapi.dll kernel32.dll kernelbase.dll l3codeca.acm l3codecx.ax localspl.dll mfasfsrcsnk.dll mfh264enc.dll mfmp4srcsnk.dll mfplat.dll mmdevapi.dll mountmgr.sys mp3dmod.dll mpr.dll msacm32.dll msadp32.acm msauddecmft.dll msdmo.dll msg711.acm msgsm32.acm msimg32.dll msisip.dll msmpeg2vdec.dll msvcp120.dll msvcp140.dll msvcr120.dll msvcrt.dll msvdsp.dll msvfw32.dll msvproc.dll ndis.sys netapi32.dll newdev.dll nsi.dll nsiproxy.sys ntdll.dll ntoskrnl.exe ole32.dll oleacc.dll oleaut32.dll openal32.dll opengl32.dll plugplay.exe powrprof.dll propsys.dll psapi.dll qcap.dll qedit.dll quartz.dll resampledmo.dll rpcrt4.dll rpcss.exe rsaenh.dll rtworkq.dll rundll32.exe sechost.dll services.exe setupapi.dll shcore.dll shell32.dll shlwapi.dll spoolss.dll start.exe svchost.exe ucrtbase.dll urlmon.dll user32.dll userenv.dll uxtheme.dll vcruntime140.dll vcruntime140_1.dll version.dll vidreszr.dll wevtsvc.dll win32u.dll windowscodecs.dll wineboot.exe winebth.sys winebus.sys winedevice.exe winedmo.dll winehid.sys wineps.drv winevulkan.dll winhttp.dll wininet.dll winmm.dll winprint.dll winspool.drv wintrust.dll wmvdecod.dll ws2_32.dll wsock32.dll wtsapi32.dll xaudio2_7.dll xinput1_3.dll xinput1_4.dll'.split())
def wbytes(zf, arc, data, comp):
    zi = zipfile.ZipInfo(arc, date_time=(2024,1,1,0,0,0)); zi.compress_type, zi.external_attr = comp, 0o644 << 16
    zf.writestr(zi, data, compress_type=comp)
wfile = lambda zf, src, arc, comp: wbytes(zf, arc, src.read_bytes(), comp)
rz, adll = work / 'wine_runtime.zip', arm / 'aotx64ec.dll'
if not rz.is_file() or adll.stat().st_mtime > rz.stat().st_mtime:
    tmp = work / 'wine_runtime.zip.tmp'
    with zipfile.ZipFile(tmp, 'w', compression=zipfile.ZIP_DEFLATED, compresslevel=6) as z:
        for p in sorted(w_win.iterdir()):
            if p.is_file() and (p.name.lower() in curated or p.name.lower().startswith(('api-ms-','ext-ms-'))):
                wfile(z, p, f'wine/lib/wine/aarch64-windows/{p.name}', zipfile.ZIP_DEFLATED)
        wfile(z, adll, 'wine/lib/wine/aarch64-windows/aotx64ec.dll', zipfile.ZIP_DEFLATED)
        for d in ('d3d11.dll','dxgi.dll'): wfile(z, dxvk_out / d, f'dxvk/{d}', zipfile.ZIP_DEFLATED)
        sw = wine_out / 'share/wine'
        winf = ((sw / 'wine.inf').read_text(encoding='utf-8').replace('RegisterDlls=RegisterDllsSection', ';RegisterDlls=RegisterDllsSection')
                .replace('CopyFiles=ColorFiles,EtcFiles,InfFiles,NlsFiles,SortFiles,WinmdFiles', 'CopyFiles=NlsFiles,SortFiles')
                .replace('CopyFiles=NlsFiles,WinmdFiles', 'CopyFiles=NlsFiles').replace('[Misc]\n', '[Misc]\nHKCU,Software\\Wine\\Drivers,"Graphics",,"null"\n', 1))
        wbytes(z, 'wine/share/wine/wine.inf', winf.encode('utf-8'), zipfile.ZIP_DEFLATED)
        wbytes(z, 'prefix/user.reg', ('WINE REGISTRY Version 2\n;; All keys relative to \\\\User\\\\S-1-5-21-0-0-0-1000\n#arch=win64\n\n[Software\\\\Wine\\\\Drivers] 1704067200\n"Graphics"="null"\n').encode('utf-8'), zipfile.ZIP_DEFLATED)
        for sub in ('nls','fonts'):
            for p in sorted((sw / sub).iterdir()):
                if p.is_file(): wfile(z, p, f'wine/share/wine/{sub}/{p.name}', zipfile.ZIP_DEFLATED)
    tmp.replace(rz)
libs = [('libaotx_launcher_jni.so', arm/'libaotx_launcher_jni.so'), ('libaotx_surface_bridge.so', bridge_so),
        ('libaotx_hodll64.so', arm/'libaotx_hodll64.so'), ('libaotx64ec.so', arm/'aotx64ec.so'), ('aotx64ec.so', arm/'aotx64ec.so'),
        ('libandroid-shmem.so', wine_out/'lib/libandroid-shmem.so'), ('libfreetype.so', wine_out/'lib/libfreetype.so'),
        ('libwine_bin.so', w_unix/'wine'), ('libwine_preloader.so', w_unix/'wine-preloader'), ('libwine_wineserver.so', wine_out/'bin/wineserver')
       ] + [(f'libwine_unix_{p.name}', p) for p in sorted(w_unix.iterdir()) if p.is_file() and p.suffix == '.so']
for name, src in libs:
    loads = [l.split() for l in subprocess.check_output(['readelf', '-lW', str(src)], text=True).splitlines() if l.strip().startswith('LOAD ')]
    assert loads and all(s[-1] == '0x4000' and not set('WE').issubset(''.join(s[6:-1])) for s in loads), (name, loads)
asm = work / 'assembled.apk'; asm.write_bytes((work / 'base.apk').read_bytes())
with zipfile.ZipFile(asm, 'a') as z:
    wfile(z, work / 'dex/classes.dex', 'classes.dex', zipfile.ZIP_DEFLATED)
    for p in sorted((work / 'preset').iterdir()):
        if p.is_file() and p.name.startswith('dx11_window_probe.') and not p.name.endswith('.json'):
            wfile(z, p, f'assets/preset/{p.name}', zipfile.ZIP_DEFLATED)
    wfile(z, rz, 'assets/wine_runtime.zip', zipfile.ZIP_STORED)
    for name, src in libs: wfile(z, src, f'lib/arm64-v8a/{name}', zipfile.ZIP_STORED)
print(f'Assembled APK: {len(libs)} arm64-v8a libs, size={asm.stat().st_size/1048576:.2f} MiB')
PY

"$bt/zipalign" -f -P 16 4 "$work/assembled.apk" "$work/aligned.apk"
keystore="$work/debug.keystore"
[[ -f $keystore ]] || keytool -genkeypair -keystore "$keystore" -storetype PKCS12 -storepass aotx64debug -keypass aotx64debug -alias aotxdebug -dname 'CN=aotx64 local debug,O=aotx64' -keyalg RSA -keysize 2048 -validity 3650 >&2
"$bt/apksigner" sign --ks "$keystore" --ks-key-alias aotxdebug --ks-pass pass:aotx64debug --key-pass pass:aotx64debug --out "$apk" "$work/aligned.apk"
"$bt/zipalign" -c -P 16 4 "$apk"
"$bt/apksigner" verify --verbose "$apk" | tee "$work/apksigner.verify.log"
python3 - "$bt/aapt2" "$apk" <<'PY'
import subprocess, sys
aapt2, apk = sys.argv[1], sys.argv[2]
assert not [l for l in subprocess.check_output([aapt2,'dump','permissions',apk], text=True).splitlines() if l.strip().startswith('uses-permission:')]
xml = subprocess.check_output([aapt2,'dump','xmltree',apk,'--file','AndroidManifest.xml'], text=True)
idx = xml.find('GameSurfaceActivity'); assert idx >= 0 and ('exported(0x01010010)=false' in xml[idx:idx+600] or 'exported=(type 0x12)0x0' in xml[idx:idx+600])
print('PASS APK manifest: 0 permissions, GameSurfaceActivity exported=false')
PY
sha256sum "$apk"; echo "PASS W7-2b APK built and verified: $apk"
[[ $mode == --live ]] || exit 0

# 6. Live RMX5051 untrusted_app verification with mandatory cleanup trap.
dev=(adb); [[ -z ${ANDROID_SERIAL:-} ]] || dev+=(-s "$ANDROID_SERIAL")
[[ $("${dev[@]}" shell getprop ro.product.model | tr -d '\r') == RMX5051 ]] || { echo "Expected RMX5051" >&2; exit 1; }
installed=0 logcat_pid=''
cleanup() {
    local rc=$? ws tmp_left; trap - EXIT
    [[ -z $logcat_pid ]] || { kill "$logcat_pid" >/dev/null 2>&1 || true; wait "$logcat_pid" >/dev/null 2>&1 || true; logcat_pid=''; }
    if (( installed )); then
        "${dev[@]}" shell am broadcast -a "$pkg.ACTION_CONTROL" -p "$pkg" --es cmd stop >/dev/null 2>&1 || true
        sleep 0.5; "${dev[@]}" shell am force-stop "$pkg" >/dev/null 2>&1 || true; sleep 0.5
        "${dev[@]}" uninstall "$pkg" >&2 || rc=1
        [[ -z $("${dev[@]}" shell pm path "$pkg" | tr -d '\r') ]] || { echo "CLEANUP FAIL: $pkg still installed" >&2; rc=1; }
    fi
    ws=$("${dev[@]}" shell "ps -A -o PID,NAME,ARGS | grep -E 'wineserver|libwine_wineser' | grep -v grep || true" | tr -d '\r')
    [[ -z $ws ]] || { echo "CLEANUP FAIL: wineserver: $ws" >&2; rc=1; }
    tmp_left=$("${dev[@]}" shell "find /data/local/tmp -maxdepth 1 -name 'aotx_*' -print 2>/dev/null || true" | tr -d '\r')
    [[ -z $tmp_left ]] || { echo "CLEANUP FAIL: aotx_*: $tmp_left" >&2; rc=1; }
    echo "CLEANUP VERIFIED (rc=$rc): pm_path=empty wineserver=0 aotx_tmp=0" >&2; exit "$rc"
}
trap cleanup EXIT

"${dev[@]}" install -r --no-incremental "$apk" >&2; installed=1
"${dev[@]}" shell input keyevent KEYCODE_WAKEUP >/dev/null 2>&1 || true
since=$("${dev[@]}" shell 'date +"%m-%d %H:%M:%S.%3N"' | tr -d '\r'); : > "$work/live_logcat.log"
"${dev[@]}" logcat -T "$since" -v time 'AOTX_W7_2A:V' 'AndroidRuntime:E' 'DEBUG:I' 'auditd:I' '*:S' >> "$work/live_logcat.log" 2>&1 &
logcat_pid=$!
launch() { "${dev[@]}" shell am start -W --activity-single-top -n "$pkg/.MainActivity" --es aotx.preset dx11_window_probe >&2; }
control() { "${dev[@]}" shell am broadcast -a "$pkg.ACTION_CONTROL" -p "$pkg" --es cmd "$@" >/dev/null; }
app_pid() { "${dev[@]}" shell pidof "$pkg" | tr -d '\r'; }
stop_and_wait() {
    [[ -n $app_uid ]] || return 1; control stop
    for ((k=0;k<60;k++)); do
        sleep 0.2
        if [[ $(grep -c 'session_stopped' "$work/live_logcat.log" || :) -ge $1 ]]; then
            ! "${dev[@]}" shell ps -A | tr -d '\r' | grep -E "^$app_uid +.*(wineserver|libwine_|dx11_window_probe)" && [[ $(app_pid) == "$first_pid" ]] && return 0
        fi
    done; echo "FAIL session $1 teardown" >&2; return 1
}

launch; first_pid=$(app_pid); [[ $first_pid =~ ^[0-9]+$ ]]
rendered=0 ipc_sent=0 ps_z_snap='' app_uid=''
for ((i=0; i<90; ++i)); do
    if (( !ipc_sent )) && grep -Fq '"event":"start_session"' "$work/live_logcat.log"; then control ipc_selftest; ipc_sent=1; fi
    control telemetry || true; sleep 0.5
    [[ -n $app_uid ]] || app_uid=$("${dev[@]}" shell "ps -A | grep -F '$pkg' | head -n 1" | awk '{print $1}' | tr -d '\r')
    cur_ps=$("${dev[@]}" shell ps -A -Z | tr -d '\r' | awk -v u="$app_uid" '$2==u'); [[ -z $cur_ps ]] || ps_z_snap="$cur_ps"
    if grep -F 'Session failed:' "$work/live_logcat.log"; then exit 1; fi
    last_json=$(grep -F '"frames_presented"' "$work/live_logcat.log" | tail -n 1 || true)
    if [[ -n $last_json ]]; then
        read -r frames is_run ec < <(python3 -c 'import json,sys; d=json.loads("{"+sys.argv[1].split("{",1)[1]); print(d.get("frames_presented",0), int(bool(d.get("running",False))), d.get("exit_code",-1))' "$last_json" 2>/dev/null || echo "0 1 -1")
        if (( frames >= 10 )); then rendered=1; break; fi
        if (( !is_run && ec >= 0 && frames == 0 && i >= 6 )); then echo "Early Wine exit ($ec)" >&2; break; fi
    fi
done

(( ipc_sent )) || { control ipc_selftest; ipc_sent=1; }
for ((k=0; k<40; ++k)); do grep -Fq '"event":"ipc_selftest"' "$work/live_logcat.log" && break; sleep 0.25; done
control audio_selftest; sleep 1.0; control driver_selftest; sleep 0.8; control telemetry; sleep 0.4
for m in 0 1 2 3 4; do
    for k in 1 2 3 4 5 6; do control upscaler --ei mode "$m" --ef sharpness 0.5 --ei preset 2; sleep 0.12; done
    sleep 0.3; control telemetry; sleep 0.4
    "${dev[@]}" exec-out screencap -p > "$work/live_mode_${m}.png"
done
for p in 0 1 2 3; do control input_preset --ei preset "$p" --ei mouse_mode $((p % 3)); sleep 0.2; done
control telemetry; sleep 0.4
control resize --ei width 1280 --ei height 720; sleep 1.2; control telemetry; sleep 0.4
"${dev[@]}" shell input keyevent KEYCODE_HOME >/dev/null; sleep 1.5
launch; sleep 1.5; control telemetry; sleep 0.6
stop_and_wait 1
launch; [[ $(app_pid) == "$first_pid" ]]
for ((i=0;i<60;i++)); do
    control telemetry; sleep 0.3
    grep -E '"frames_presented":[1-9][0-9]*,.*"session":2,"paused":false' "$work/live_logcat.log" >/dev/null && break || true
done
sleep 0.5; control telemetry; sleep 0.3; stop_and_wait 2
[[ -z $logcat_pid ]] || { kill "$logcat_pid" >/dev/null 2>&1 || true; wait "$logcat_pid" >/dev/null 2>&1 || true; logcat_pid=''; }
printf '%s\n' "$ps_z_snap" > "$work/live_ps_z.txt"

python3 - "$work" "$rendered" "$first_pid" <<'PY'
import json, pathlib, re, sys
from PIL import Image
work, rendered, fpid = pathlib.Path(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3])
log_txt, ps_z = (work/'live_logcat.log').read_text(errors='replace'), (work/'live_ps_z.txt').read_text(errors='replace')
tel_records = []
for line in log_txt.splitlines():
    idx = line.find('{')
    if idx < 0: continue
    try: obj = json.loads(line[idx:])
    except ValueError: continue
    if isinstance(obj, dict) and 'frames_presented' in obj and 'maps_scan_ok' in obj: tel_records.append(obj)
s1 = [t for t in tel_records if t.get('session')==1 and t['frames_presented']>0 and not t['paused']]
s2 = [t for t in tel_records if t.get('session')==2 and t['frames_presented']>0 and not t['paused']]
assert s1 and s2 and rendered, f'Missing rendered sessions\n{log_txt[-1500:]}'
tel = next(t for t in reversed(s1) if t['resume_count']==1 and t['pause_count']==1); r = s2[0]
assert r['pid']==tel['pid']==fpid and r['pause_count']==r['resume_count']==0 and r['running'] and r['child_pid']>0 and r['child_pid']!=tel['child_pid']
assert r['maps_scan_ok'] and r['aotx_wx_count']==r['total_wx_count']==0 and tel['wine_telemetry_valid'] and tel['wine_maps_scan_ok'] and tel['wine_total_wx_count']==0
names, modes = ['Off','SGSR 1','SGSR 1 HQ','NIS','Integer'], {}
for m in range(5):
    sc = work/f'live_mode_{m}.png'; img = Image.open(sc).convert('RGB'); w, h = img.size; step = max(1, min(w,h)//160)
    navy = red = green = blue = nonblack = total = 0
    for y in range(int(h*0.2), int(h*0.85), step):
        for x in range(int(w*0.2), int(w*0.8), step):
            rv, gv, bv = img.getpixel((x, y)); total += 1
            if rv+gv+bv > 15: nonblack += 1
            if rv<=20 and gv<=28 and 15<=bv<=65 and bv>rv: navy += 1
            if rv>=120 and rv>gv+30 and rv>bv+30: red += 1
            if gv>=120 and gv>rv+25 and gv>bv+20: green += 1
            if bv>=120 and bv>rv+30: blue += 1
    sc_ok = (nonblack > total*0.25 and (red+green+blue) >= 20 and navy >= 20)
    mtels = [t for t in s1 if t.get('upscaler_mode')==m and t.get('render_preset')==2 and t.get('upscaler_vulkan_active') and t.get('upscaler_pass_p50_ms',0)>0]
    assert mtels, f'No Vulkan telemetry for mode {m} ({names[m]})'
    mt = mtels[-1]
    modes[str(m)] = dict(name=names[m], screencap=str(sc), screencap_size=[w,h], screencap_ok=sc_ok,
        screencap_stats=dict(total=total, nonblack=nonblack, navy=navy, red=red, green=green, blue=blue),
        **{k: mt.get(k) for k in ('fps','p50_ms','p99_ms','low_1pct_fps','low_01pct_fps','thermal_headroom',
           'upscaler_vulkan_active','upscaler_pipelines_ready','upscaler_pass_p50_ms','upscaler_pass_p99_ms','upscaler_frames_presented')})
    assert sc_ok and mt.get('upscaler_vulkan_active') and mt.get('upscaler_pipelines_ready') and mt.get('upscaler_pass_p50_ms', 0) > 0 and mt.get('upscaler_pass_p99_ms', 0) > 0, modes[str(m)]
app_l = [l for l in ps_z.splitlines() if 'dev.aotx64.launcher' in l]
wine_l = [l for l in ps_z.splitlines() if any(k in l for k in ('libwine_','wineserver','dx11_window_probe')) or l.endswith(' wine')]
selinux_ok = bool(app_l) and all(l.startswith('u:r:untrusted_app') for l in app_l + wine_l)
fatal_crash = bool(re.search(r'FATAL EXCEPTION|Fatal signal 11|Fatal signal 6', log_txt))
avc = [l for l in log_txt.splitlines() if 'avc: denied' in l and 'untrusted_app' in l]
tel.update(relaunch_same_pid_ok=True, upscaler_modes=modes,
    relaunch={k: r[k] for k in ('session','pid','child_pid','frames_presented','pause_count','resume_count','paused','maps_scan_ok','total_wx_count','aotx_wx_count','cache_hit','wine_maps_scan_ok','wine_total_wx_count')},
    live_verification=dict(rendered_before_lifecycle=bool(rendered), selinux_untrusted_app_ok=selinux_ok,
        ps_z_app=app_l, ps_z_wine=wine_l, fatal_crash=fatal_crash, avc_denial_count=len(avc)))
(work/'live_telemetry.json').write_text(json.dumps(tel, indent=2) + '\n')
print(json.dumps(tel, indent=2))
assert not fatal_crash and not avc and wine_l and selinux_ok, tel['live_verification']
assert tel.get('maps_scan_ok') and tel.get('aotx_wx_count')==0 and tel.get('total_wx_count')==0, tel
assert tel.get('w7_2b_aaudio_live_ok') and tel.get('aaudio_low_latency'), tel
assert tel.get('w7_2b_audio_shm_pcm_ok') and tel.get('pcm_frames_received',0)>0 and tel.get('pcm_energy_q30',0)>0, tel
assert tel.get('w7_2b_driver_fallback_ok') and tel.get('w7_2b_driver_window_reinit_ok') and 'Adreno' in tel.get('vk_device_name','') and tel.get('vk_active_driver')=='system', tel
assert tel.get('w7_2b_input_drain_ok') and tel.get('input_received',0)>1024 and tel.get('input_dropped',-1)==0, tel
assert tel.get('input_enqueued',0)>1024 and tel.get('resize_buffers_ok') and tel.get('pause_count',0)>=1 and tel.get('resume_count',0)>=1, tel
print('PASS LIVE RMX5051 W7-2b verification!')
PY
cleanup
