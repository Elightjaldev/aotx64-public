#!/bin/bash
# Pass a single-game log. Passive checks only: synthetic test PCM must not count.
set -eu
log=${1:?logcat from the foreground game}
! grep -q 'err:msvcrt:_wassert\|err:mmdevapi:load_driver\|err:mmdevapi:init_driver\|W9.*test.tone' "$log" || exit 1
grep -q 'W9 MMDevAPI render' "$log"
grep -Eq 'W9 AAudio STARTED .*rate=48000 .*frames_written=[1-9][0-9]* pcm=[1-9][0-9]* rms=0\.[0-9]*[1-9].*peak=0\.[0-9]*[1-9]' "$log"
grep -q 'W9 XInput state slot=0' "$log"
grep -q 'staged=0 AHB .*submit=0' "$log"
! grep -Eq '"(wine_)?total_wx_count":[1-9]' "$log"
