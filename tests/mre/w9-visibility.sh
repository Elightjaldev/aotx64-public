#!/bin/bash
# Hiding controls must not cause the TLD controller-disconnected modal.
set -eu
file=${1:?single game log, starting with touch enabled}
grep -q 'W9 XInput state slot=0' "$file"
grep -q 'W9 initial pad connected=1' "$file"
! grep -q 'W9 XInput waiting: bridge=1' "$file"
