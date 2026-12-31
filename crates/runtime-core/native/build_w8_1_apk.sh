#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
native=crates/runtime-core/native
export AOTX_BUILD_W81=1
case ${1:---apk} in
  --jvm-tests|--host-asan|--host-tsan) exec bash "$native/build_w7_2c_apk.sh" "$@" ;;
  --live|--apk) ;;
  *) echo 'usage: --apk | --live | --host-asan | --host-tsan | --jvm-tests' >&2; exit 2 ;;
esac
mkdir -p target/w81
bash "$native/w8_1_win32u.sh"
cp "${AOTX_W62_STAGING_DIR:-$HOME/aotx64_staging/w62}/build/w81/win32u.so" target/w81/
bash "$native/build_w7_2c_apk.sh" --apk
if [[ ${1:-} == --live ]]; then exec bash "$native/w8_1_live.sh"; fi
