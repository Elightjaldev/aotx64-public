#!/usr/bin/env bash
# W8-2b offline APK builder: DX11 23-DLL closure, automatic PE closure audit, versionName="0.8.2b".
set -euo pipefail
cd "$(dirname "$0")/../../.."
native=crates/runtime-core/native
stage=${AOTX_W62_STAGING_DIR:-$HOME/aotx64_staging/w62}
export AOTX_BUILD_W82B=1
case ${1:---apk} in
  --jvm-tests|--host-asan|--host-tsan) exec bash "$native/build_w7_2c_apk.sh" "$@" ;;
  --live|--apk|--dev-apk) ;;
  *) echo 'usage: --dev-apk | --apk | --live | --host-asan | --host-tsan | --jvm-tests' >&2; exit 2 ;;
esac
mkdir -p target/w82b
if [[ ${1:-} == --dev-apk ]]; then exec bash "$native/build_w7_2c_apk.sh" --dev-apk; fi
bash "$native/w8_1_win32u.sh"
cp -f "$stage/build/w81/win32u.so" target/w82b/
bash "$native/build_w7_2c_apk.sh" --apk
python3 - target/w82b/aotx64-launcher-debug.apk "${AOTX_W11_DIR:-$stage/../w11_compat}/builtin/arm" <<'PY'
import hashlib, io, pathlib, sys, zipfile
apk_path, dxvk_dir = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
dx11_23 = set("wined3d.dll pdh.dll avrt.dll msvcp140_1.dll ncrypt.dll vcomp140.dll msvcp140_2.dll d3d10core.dll d3d9.dll d3dcompiler_43.dll d3dx11_43.dll vulkan-1.dll xaudio2_8.dll x3daudio1_7.dll xapofx1_5.dll xinput9_1_0.dll evr.dll wmvcore.dll schannel.dll wer.dll ddraw.dll glu32.dll dxva2.dll".split())
w82_req = set("wintypes.dll xaudio2_9.dll jsproxy.dll mf.dll mfplat.dll mfreadwrite.dll d3dcompiler_47.dll xinput1_4.dll xinput1_3.dll dinput8.dll bcrypt.dll winhttp.dll dbghelp.dll ucrtbase.dll vcruntime140.dll vcruntime140_1.dll uiautomationcore.dll".split())
with zipfile.ZipFile(apk_path) as apk, zipfile.ZipFile(io.BytesIO(apk.read("assets/wine_runtime.zip"))) as wine:
    names = {f.filename for f in wine.infolist() if f.file_size}
    win_mods = {n.rsplit("/", 1)[-1].lower() for n in names if n.startswith("wine/lib/wine/aarch64-windows/")}
    missing = (dx11_23 | w82_req) - win_mods - {p[5:] for p in names if p.startswith("dxvk/")}
    if missing:
        raise SystemExit(f"W8-2b missing Wine modules in APK: {sorted(missing)}")
    for d in ("d3d8.dll", "d3d9.dll", "d3d10core.dll", "d3d11.dll", "dxgi.dll"):
        if f"wine/lib/wine/aarch64-windows/{d}" in names:
            raise SystemExit(f"W8-2b ERROR: Wine {d} overwrote DXVK slot")
        want = hashlib.sha256((dxvk_dir / d).read_bytes()).hexdigest()
        got = hashlib.sha256(wine.read(f"dxvk/{d}")).hexdigest()
        if got != want:
            raise SystemExit(f"W8-2b ERROR: DXVK {d} SHA-256 mismatch ({got} != {want})")
print(f"PASS W8-2b APK verified: {apk_path} ({apk_path.stat().st_size} B, {apk_path.stat().st_size/1048576:.2f} MiB), 23 DX11 + 17 W82 DLLs present, 5 DXVK builtins intact")
PY
if [[ ${1:-} == --live ]]; then exec bash "$native/w8_2b_live.sh"; fi
