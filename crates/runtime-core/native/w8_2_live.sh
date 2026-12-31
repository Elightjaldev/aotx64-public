#!/usr/bin/env bash
# Real processes only. No adb push, in-place game update or on-device log files.
set -euo pipefail
cd "$(dirname "$0")/../../.."
work=target/w82 pkg=dev.aotx64.launcher
phase=${1:-live}
[[ $phase =~ ^[a-z0-9_]+$ && $(adb shell getprop ro.product.model) == RMX5051 ]]
[[ -z $(adb shell pm list packages "$pkg") ]] || { echo 'Refusing to overwrite existing package'; exit 1; }
installed=0 logger=''
control(){ adb shell am broadcast -a "$pkg.ACTION_CONTROL" -p "$pkg" --es cmd "$1" >/dev/null; }
stoplog(){ if [[ -n $logger ]]; then kill "$logger" || true; wait "$logger" || :; logger=''; fi; }
cleanup(){
    stoplog
    if (( installed )); then
        adb shell am force-stop "$pkg"
        adb uninstall "$pkg"
        [[ -z $(adb shell pm list packages "$pkg") ]]
    fi
}
trap cleanup EXIT
adb install --no-incremental "$work/aotx64-launcher-debug.apk"; installed=1
adb shell appops set dev.aotx64.launcher MANAGE_EXTERNAL_STORAGE allow || echo "Check effective UID grant"
if ! adb shell appops get "$pkg" MANAGE_EXTERNAL_STORAGE | grep -w allow; then
    echo 'Confirm system access for aotx64 Launcher on the device (60 s)'
    adb shell am start -W -a android.settings.MANAGE_APP_ALL_FILES_ACCESS_PERMISSION -d "package:$pkg"
    for ((i=0;i<60;i++)); do
        adb shell appops get "$pkg" MANAGE_EXTERNAL_STORAGE | grep -w allow && break
        sleep 1
    done
    adb shell appops get "$pkg" MANAGE_EXTERNAL_STORAGE | grep -w allow
fi
adb shell input keyevent KEYCODE_WAKEUP
for preset in tld lushfoil; do
    base=${work}/${phase}_w82_${preset}; log=$base.log
    since=$(adb shell 'date +"%m-%d %H:%M:%S.%3N"')
    adb logcat -T "$since" -v threadtime AOTX_W7_2A:V AndroidRuntime:E DEBUG:I auditd:I libc:E '*:S' > "$log" 2>&1 & logger=$!
    adb shell am start -W -n "$pkg/.MainActivity" --es aotx.preset "$preset"
    pid=$(adb shell pidof "$pkg"); uid_app=$(adb shell ps -A | awk -v p="$pid" '$2==p{print $1}')
    [[ -n $uid_app ]]
    for ((i=0;i<120;i++)); do
        grep -Eq 'start_session|Session failed:|FATAL EXCEPTION|observed_ms=' "$log" && break
        sleep 0.25
    done
    : > "$base.ps"
    for ((i=0;i<90;i++)); do
        adb shell ps -A -o LABEL,USER,PID,PPID,RSS,NAME | awk -v u="$uid_app" '$2==u' >> "$base.ps"
        if ((i==0 || i==10 || i==45 || i==85)); then adb exec-out screencap -p > "$base.png"; fi
        control telemetry; sleep 0.4
        grep -Eq 'observed_ms=|Session failed:|FATAL EXCEPTION|session_stopped' "$log" && break
    done
    grep -iE 'dxvk|vulkan|adreno' "$log" | grep -v '"running":' > "$base.dxvk" || :
    control stop; sleep 2
    adb shell am force-stop "$pkg"; stoplog
    grep -E 'W82 exec=|observed_ms=|Session failed:|FATAL EXCEPTION' "$log" | tail -6 || :
    [[ -s $base.png && -s $base.ps ]] && grep -q 'W82 exec=' "$log" || echo "INCOMPLETE $preset"
done
