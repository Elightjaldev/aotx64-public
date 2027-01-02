#!/usr/bin/env bash
# Feed a single AOTX_W7_2A launch log, including the menu (not just splash).
set -euo pipefail
case $#:${1:-} in
    2:--tld480) game=tld; log=$2;;
    1:*) game=lush; log=$1;;
    *) echo "usage: $0 Lushfoil.log | --tld480 TLD.log" >&2; exit 2;;
esac
[[ -r $log ]] || exit 2
if grep -E 'Failed to create D3D11 device|Failed to create device, res -8|VK_ERROR_DEVICE_LOST|Fatal signal|: -13($|[^0-9])' "$log"; then exit 1; fi
if [[ $game == tld ]]; then
    # Unity switches to exclusive mode *after* presenting the splash.
    # The windowed swapchain alone is not evidence that the scene stayed AHB.
    awk '/Setting display mode:/ { if ($0 !~ /854x480@/) bad=1; mode=1 }
        /upscaler frame_idx=/ && mode {
            if ($0 !~ /854x480 staged=0 AHB .*submit=0/) bad=1
            frames++
        }
        END { exit bad || frames < 2 }' "$log"
    echo 'PASS TLD 854x480 exclusive, zero-copy Present after splash'
    exit 0
fi
[[ $(grep -c 'Using feature level D3D_FEATURE_LEVEL_11_1' "$log") == 2 ]]
grep -q 'upscaler frame_idx=.*960x540 staged=0 AHB .*submit=0' "$log"
echo 'PASS Lushfoil FL11_1 x2, device creation and zero-copy Present'
