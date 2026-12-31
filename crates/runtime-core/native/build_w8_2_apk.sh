#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
native=crates/runtime-core/native
export AOTX_BUILD_W82=1
case ${1:---apk} in
  --jvm-tests|--host-asan|--host-tsan) exec bash "$native/build_w7_2c_apk.sh" "$@" ;;
  --live|--apk) ;;
  *) echo 'usage: --apk | --live | --host-asan | --host-tsan | --jvm-tests' >&2; exit 2 ;;
esac
mkdir -p target/w82
bash "$native/w8_1_win32u.sh"
cp "${AOTX_W62_STAGING_DIR:-$HOME/aotx64_staging/w62}/build/w81/win32u.so" target/w82/
bash "$native/build_w7_2c_apk.sh" --apk
# Regression: winhttp.dll must also resolve its own dependencies (c0000135).
python3 - target/w82/aotx64-launcher-debug.apk <<'PY'
import io, sys, zipfile
required = set("wintypes.dll xaudio2_9.dll jsproxy.dll mf.dll mfplat.dll mfreadwrite.dll d3dcompiler_47.dll xinput1_4.dll xinput1_3.dll dinput8.dll bcrypt.dll winhttp.dll dbghelp.dll ucrtbase.dll vcruntime140.dll vcruntime140_1.dll uiautomationcore.dll".split())
with zipfile.ZipFile(sys.argv[1]) as apk, zipfile.ZipFile(io.BytesIO(apk.read("assets/wine_runtime.zip"))) as wine:
    missing = required - {f.filename.split("/")[-1].lower() for f in wine.infolist() if f.file_size and "/aarch64-windows/" in f.filename}
    if missing: raise SystemExit(f"W82 missing Wine modules: {sorted(missing)}")
print("PASS W82 DLLs including WINHTTP -> jsproxy")
PY
if [[ ${1:-} == --live ]]; then exec bash "$native/w8_2_live.sh"; fi
