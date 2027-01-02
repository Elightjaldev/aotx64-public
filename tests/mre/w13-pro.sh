#!/usr/bin/env bash
# Real launchers may append tens of MiB of payload after the resources.
set -euo pipefail
cd "$(dirname "$0")/../.."
n=crates/runtime-core/native
bash "$n/build_w8_2b_apk.sh" --jvm-tests
