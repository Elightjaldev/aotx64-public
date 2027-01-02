#!/bin/bash
# Start before any SurfaceView exists: Android 15 lazily creates DecorView.
set -eu
pkg=dev.aotx64.launcher
adb shell am start -W -n "$pkg/.MainActivity" >/dev/null
sleep 1
adb shell dumpsys window | grep -q "mCurrentFocus=.*$pkg/.*MainActivity"
