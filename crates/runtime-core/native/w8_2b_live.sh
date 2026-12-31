#!/usr/bin/env bash
# W8-2b extended live diagnostic runner for RMX5051 (untrusted_app, /storage/emulated/0/games).
# Real processes only. Never modifies or deletes anything in /storage/emulated/0/games.
# Env knobs:
#   W82B_TIMEOUT_S=150          Per-game observation window in seconds (recommended 120-180).
#   W82B_POST_PRESENT_S=0     Lushfoil: override timeout after first Present, capture first RGB.
#   W82B_STABLE_FRAMES=60       Minimum frames_presented + consecutive growth for early exit.
#   W82B_STABLE_STREAK=10       Consecutive progressing telemetry ticks (~5s) for early exit.
#   W82B_PRESETS="tld lushfoil" Space-separated presets to run.
#   W82B_GRANT_WAIT_S=60        Seconds to wait for interactive MANAGE_EXTERNAL_STORAGE grant.
# Usage: w8_2b_live.sh [phase] [--full-sha256] [--update-existing]
# Updating a development install preserves its data and leaves the package stopped.
set -euo pipefail
cd "$(dirname "$0")/../../.."
export LC_ALL=C.UTF-8

work=target/w82b pkg=dev.aotx64.launcher apk=target/w82b/aotx64-launcher-debug.apk
phase=live snap_mode=stat update=0
for arg; do
    case $arg in
        --full-sha256) snap_mode=full ;;
        --update-existing) update=1 ;;
        -*) echo "Unsupported option: $arg" >&2; exit 2 ;;
        *) phase=$arg ;;
    esac
done
timeout_s=${W82B_TIMEOUT_S:-150}
post_s=${W82B_POST_PRESENT_S:-0}
[[ $post_s =~ ^[0-9]+$ ]] || exit 2
stable_frames=${W82B_STABLE_FRAMES:-60}
stable_streak=${W82B_STABLE_STREAK:-10}
presets=${W82B_PRESETS:-"tld lushfoil"}
grant_wait_s=${W82B_GRANT_WAIT_S:-60}

[[ $phase =~ ^[a-z0-9_]+$ && $timeout_s =~ ^[0-9]+$ && $timeout_s -ge 10 ]] || { echo "Invalid args/timeout" >&2; exit 2; }
[[ -s $apk ]] || { echo "Missing $apk (run build_w8_2b_apk.sh --apk first)" >&2; exit 2; }

dev=(adb); [[ -z ${ANDROID_SERIAL:-} ]] || dev+=(-s "$ANDROID_SERIAL")
sh_adb() { "${dev[@]}" shell "$@" | tr -d '\r'; }
[[ $(sh_adb getprop ro.product.model) == RMX5051 ]] || { echo "Expected RMX5051" >&2; exit 1; }
existing=$(sh_adb pm list packages "$pkg")
if [[ -n $existing ]]; then
    [[ $update == 1 && $existing == "package:$pkg" ]] || { echo "Refusing to overwrite existing package $pkg" >&2; exit 1; }
    sh_adb appops get "$pkg" MANAGE_EXTERNAL_STORAGE | grep -w allow >/dev/null || { echo 'Existing install needs storage grant' >&2; exit 1; }
else update=0; fi
for preset in $presets; do [[ $preset == tld || $preset == lushfoil ]] || exit 2; done
mkdir -p "$work"
take_snapshot() {
    local tag=$1
    "${dev[@]}" shell -T 'cd /storage/emulated/0/games && find . -exec stat -c "%n %s %Y %f" {} +' | LC_ALL=C sort > "$work/${phase}_$tag.stat" || return 1
    [[ -s $work/${phase}_$tag.stat ]] || return 1
    if [[ $snap_mode == full ]]; then
        "${dev[@]}" shell -T 'cd /storage/emulated/0/games && find . -type f -exec sha256sum {} +' | LC_ALL=C sort > "$work/${phase}_$tag.sha256" || return 1
        [[ -s $work/${phase}_$tag.sha256 ]] && ! grep -Evq "^[0-9a-f]{64}  " "$work/${phase}_$tag.sha256" || return 1
    fi
}

installed=0 logger=''
control() { sh_adb am broadcast -a "$pkg.ACTION_CONTROL" -p "$pkg" --es cmd "$1" >/dev/null 2>&1 || true; }
stoplog() { if [[ -n $logger ]]; then kill "$logger" >/dev/null 2>&1 || true; wait "$logger" >/dev/null 2>&1 || :; logger=''; fi; }
stop_wine() {
    local servers j
    control stop
    for ((j=0; j<25; j++)); do
        servers=$(sh_adb ps -A -o NAME | awk '/^(wineserver|libwine_wineser)/') || return 1
        [[ -z $servers ]] && break
        sleep 0.2
    done
    sh_adb am force-stop "$pkg" || return 1
    for ((j=0; j<25; j++)); do
        servers=$(sh_adb ps -A -o NAME | awk '/^(wineserver|libwine_wineser)/') || return 1
        if [[ -z $servers ]]; then echo 'Verified wineserver=0' >&2; return 0; fi
        sleep 0.2
    done
    echo 'wineserver still running; refusing to continue' >&2; return 1
}
cleanup() {
    local rc=$? pkgs paths ws tmp snap_rc=0
    trap - EXIT; set +e
    stoplog
    if (( installed )); then
        stop_wine || rc=1
        if (( !update )); then "${dev[@]}" uninstall "$pkg" >&2 || rc=1; fi
    fi
    pkgs=$(sh_adb pm list packages "$pkg")
    paths=$(sh_adb pm path "$pkg" 2>/dev/null || true)
    ws=$(sh_adb "ps -A -o PID,NAME,ARGS | grep -E 'wineserver|libwine_wineser' | grep -v grep || true")
    tmp=$(sh_adb "find /data/local/tmp -maxdepth 1 -name 'aotx_*' -print 2>/dev/null || true")
    if [[ $pkgs != "$existing" || ( $update == 0 && -n $paths ) || -n $ws || -n $tmp ]]; then
        echo "CLEANUP FAIL: pkgs='$pkgs' paths='$paths' ws='$ws' tmp='$tmp'" >&2
        rc=1
    else
        echo "CLEANUP VERIFIED: package_update=$update wineserver=0 aotx_tmp=0" >&2
    fi
    if [[ -s $work/${phase}_before.stat ]]; then
        echo "[w8_2b_live] Taking read-only after-snapshot of /storage/emulated/0/games ($snap_mode)..." >&2
        take_snapshot after || snap_rc=1
        diff -u "$work/${phase}_before.stat" "$work/${phase}_after.stat" > "$work/${phase}_stat.diff" || snap_rc=1
        if [[ $snap_mode == full ]]; then
            diff -u "$work/${phase}_before.sha256" "$work/${phase}_after.sha256" > "$work/${phase}_sha256.diff" || snap_rc=1
        fi
        if (( snap_rc )); then
            echo "INTEGRITY FAIL: snapshot failed or /storage/emulated/0/games changed! See $work/${phase}_*.diff" >&2
            rc=1
        else
            echo "INTEGRITY VERIFIED: 0 diffs ($snap_mode) in /storage/emulated/0/games" >&2
        fi
    fi
    exit "$rc"
}
if (( update )); then stop_wine; fi
echo "Taking read-only before snapshot ($snap_mode)" >&2
take_snapshot before
trap cleanup EXIT
trap 'exit 130' INT TERM HUP

install_flags=(--no-incremental)
if (( update )); then install_flags+=(-r); fi
"${dev[@]}" install "${install_flags[@]}" "$apk" >&2; installed=1
if (( !update )); then sh_adb appops set "$pkg" MANAGE_EXTERNAL_STORAGE allow >/dev/null 2>&1 || true; fi
if ! sh_adb appops get "$pkg" MANAGE_EXTERNAL_STORAGE | grep -wq allow; then
    echo "NEED_USER_GRANT: Confirm MANAGE_EXTERNAL_STORAGE for $pkg on RMX5051 (${grant_wait_s}s)" >&2
    sh_adb am start -W -a android.settings.MANAGE_APP_ALL_FILES_ACCESS_PERMISSION -d "package:$pkg" >/dev/null 2>&1 || true
    for ((i=0; i<grant_wait_s; i++)); do
        sh_adb appops get "$pkg" MANAGE_EXTERNAL_STORAGE | grep -wq allow && break
        sleep 1
    done
    if ! sh_adb appops get "$pkg" MANAGE_EXTERNAL_STORAGE | grep -wq allow; then
        echo "BLOCKED: MANAGE_EXTERNAL_STORAGE not granted for $pkg" >&2
        exit 3
    fi
fi
sh_adb input keyevent KEYCODE_WAKEUP >/dev/null 2>&1 || true

summary_files=()
for preset in $presets; do
    base="${work}/${phase}_w82b_${preset}"
    log="${base}.log"
    since=$(sh_adb 'date +"%m-%d %H:%M:%S.%3N"')
    : > "$log"
    sh_adb am start -W -n "$pkg/.MainActivity" --es aotx.preset "$preset" >&2
    pid=$(sh_adb pidof "$pkg" | awk '{print $1}')
    [[ $pid =~ ^[0-9]+$ ]] || exit 1
    "${dev[@]}" logcat --pid="$pid" -T "$since" -v threadtime AOTX_W7_2A:V AndroidRuntime:E libc:E '*:S' > "$log" 2>&1 & logger=$!
    uid_app=$(sh_adb ps -A | awk -v p="$pid" '$2==p{print $1}')
    [[ -n $uid_app ]] || { echo "Failed to resolve UID for $pkg (pid=$pid)" >&2; exit 1; }

    for ((i=0; i<120; i++)); do
        grep -Eq 'Started Wine pid=|Session failed:|FATAL EXCEPTION|observed_ms=' "$log" && break
        sleep 0.25
    done

    : > "$base.ps"
    player_lines=0
    if [[ $preset == tld ]]; then : > "$base.Player.log"; fi
    show_player() {
        [[ $preset == tld ]] || return 0
        sed -n 's/^.*AOTX_W7_2A: Player\.log: //p' "$log" > "$base.Player.log"
        local count; count=$(wc -l < "$base.Player.log")
        if (( count > player_lines )); then
            tail -n +$((player_lines+1)) "$base.Player.log" | tail -n 12 >&2
            player_lines=$count
        fi
    }
    start_ts=$(date +%s)
    present_ts=0 next_cap=0 first_rgb=0
    prev_frames=0 streak=0 tick=0 stop_trigger=timeout
    while :; do
        now_ts=$(date +%s)
        elapsed=$((now_ts - start_ts))
        sh_adb ps -A -o LABEL,USER,PID,PPID,RSS,NAME | awk -v u="$uid_app" '$2==u' >> "$base.ps" || true
        if [[ $preset == lushfoil ]] && (( post_s )); then
            if (( !present_ts )) && grep -q 'vkQueuePresentKHR result=0' "$log"; then
                present_ts=$now_ts; next_cap=$now_ts
            fi
            if (( !first_rgb )) && grep -Eq 'upscaler frame_idx=.*staged=1 .*max_rgb=[1-9].*submit=0' "$log"; then
                "${dev[@]}" exec-out screencap -p > "${base}_first_rgb.png"
                first_rgb=1
            fi
            if (( present_ts && now_ts >= next_cap )); then
                "${dev[@]}" exec-out screencap -p > "${base}_plus$((now_ts-present_ts)).png"
                next_cap=$((next_cap+15))
            fi
        elif (( tick % 40 == 0 )); then
            "${dev[@]}" exec-out screencap -p > "$base.png" 2>/dev/null || true
        fi
        show_player
        control telemetry
        sleep 0.5
        tick=$((tick + 1))

        if grep -Eq 'observed_ms=|Session failed:|FATAL EXCEPTION|Fatal signal (6|11)|session_stopped' "$log"; then
            stop_trigger=process_exit_or_crash
            break
        fi

        # Check stable rendering progression for early exit.
        last_tel=$(grep -F '"frames_presented"' "$log" | grep -E '"child_pid":[1-9][0-9]*' | tail -n 1 || true)
        if [[ -n $last_tel ]]; then
            read -r cur_frames cur_run cur_ec < <(python3 -c 'import json,sys
s=sys.argv[1]; i=s.find("{")
try:
    d=json.loads(s[i:]) if i>=0 else {}
    print(int(d.get("frames_presented",0)), int(bool(d.get("running",True))), int(d.get("exit_code",-1)))
except Exception:
    print("0 1 -1")' "$last_tel")
            if (( !cur_run && cur_ec >= 0 )); then
                stop_trigger=process_exit
                break
            fi
            if (( cur_frames > prev_frames )); then
                streak=$((streak + 1))
                prev_frames=$cur_frames
            else
                streak=0
            fi
            if (( cur_frames >= stable_frames && streak >= stable_streak )) &&
               [[ $preset != lushfoil || $post_s == 0 || $first_rgb == 1 ]]; then
                stop_trigger=stable_rendering
                break
            fi
        fi

        if (( present_ts )); then
            if (( now_ts - present_ts >= post_s )); then stop_trigger=post_present_timeout; break; fi
        elif (( elapsed >= timeout_s )); then
            stop_trigger=timeout
            break
        fi
    done

    "${dev[@]}" exec-out screencap -p > "$base.png"
    [[ -s $base.png ]] || exit 1
    control telemetry; sleep 0.4
    stop_wine
    stoplog
    show_player
    sed -nE 's/^.*AOTX_W7_2A: wine_stderr: ((info:  |warn:  |err:   |debug: ).*)$/\1/p' "$log" > "$base.dxvk"

    python3 - "$preset" "$base" "$stop_trigger" "${ANDROID_SERIAL:-}" "${pid:-0}" <<'PY'
import json, pathlib, re, shlex, struct, subprocess, sys
preset, base_str, stop_trigger, serial, target_pid_s = sys.argv[1:6]
target_pid = int(target_pid_s) if target_pid_s.isdigit() else 0
base = pathlib.Path(base_str)
log_txt = base.with_suffix('.log').read_text(errors='replace')
ps_txt = base.with_suffix('.ps').read_text(errors='replace')
dxvk_txt = base.with_suffix('.dxvk').read_text(errors='replace')

# Before Wine starts the launcher can still report the last shared telemetry
# file (session=0, child_pid=-1). The launcher PID alone is not sufficient.
started = re.search(r'Started Wine pid=(\d+)\b', log_txt)
wine_pid = int(started[1]) if started else None
tels = []
# Match the first valid HUD sample *after* the successful color upload.
rgb_index = None
rgb_saved = False
for line in log_txt.splitlines():
    if not rgb_index and 'upscaler frame_idx=' in line:
        rgb = re.search(r'upscaler frame_idx=(\d+).*staged=1 .*max_rgb=[1-9].*submit=0', line)
        if not rgb: continue
        rgb_index = int(rgb[1])
    i = line.find('{')
    if i >= 0:
        try:
            o = json.loads(line[i:])
            if isinstance(o, dict) and 'frames_presented' in o and 'maps_scan_ok' in o:
                if target_pid and int(o.get('pid', 0) or 0) != target_pid:
                    continue
                if not wine_pid or o.get('child_pid') != wine_pid or not o.get('session'):
                    continue
                tels.append(o)
                if rgb_index and not rgb_saved and o['frames_presented'] >= rgb_index:
                    base.with_name(base.name + '_first_rgb.telemetry').write_text(json.dumps(o) + '\n')
                    rgb_saved = True
        except ValueError:
            pass

last = tels[-1] if tels else {}
expected = 'tld.exe' if preset == 'tld' else 'LushfoilSim-Win64-Shipping.exe'
version = re.search(r'^info: +DXVK: (v[0-9]+[.]\S*)$', dxvk_txt, re.M)
games = re.findall(r'^info: +Game: (.+)$', dxvk_txt, re.M)
instance = re.search(r'^info: +Vulkan: Found vkGetInstanceProcAddr in winevulkan[.]dll', dxvk_txt, re.M)
device = re.search(r'^info: +Device : +\S', dxvk_txt, re.M)
dxvk_ok = bool(version and instance and device and {g.lower() for g in games} == {expected.lower()})
maps_ok = bool(tels) and all(t['maps_scan_ok'] and 'total_wx_count' in t for t in tels)
wine_scans = [t for t in tels if t.get('wine_telemetry_valid')]
wine_ok = bool(wine_scans) and all(t.get('wine_maps_scan_ok') and 'wine_total_wx_count' in t for t in wine_scans)
def max_int(k, d=0): return max((int(t.get(k, d) or 0) for t in tels), default=d)
def max_flt(k, d=0.0): return max((float(t.get(k, d) or 0.0) for t in tels), default=d)

m_exit = re.findall(r'Wine exited pid=\d+ ec=(-?\d+) maxrss=([0-9.]+)MB observed_ms=([0-9.]+)', log_txt)
exit_code = int(m_exit[-1][0]) if m_exit else int(last.get('exit_code', -1) if last else -1)
wine_maxrss_mb = float(m_exit[-1][1]) if m_exit else 0.0
observed_ms = float(m_exit[-1][2]) if m_exit else 0.0
m_exec = re.search(r'W82 exec=(.+)', log_txt)

# Parse loaded modules (address -> (name, win_path)) for RVA resolution.
mods = []
for m in re.finditer(r'Loaded L"([^"]+)" at ([0-9a-fA-F]+):', log_txt):
    wpath, baddr = m.group(1), int(m.group(2), 16)
    mods.append((baddr, wpath.rsplit('\\', 1)[-1], wpath))

def find_module(addr):
    best = None
    for baddr, name, wpath in mods:
        if baddr <= addr and (addr - baddr) < 0x40000000:
            if best is None or baddr >= best[0]:
                best = (baddr, name, wpath)
    return best

def read_insn_bytes_ro(win_path, rva):
    if not win_path.lower().startswith('d:\\'):
        return None
    dev_path = '/storage/emulated/0/games/' + win_path[3:].replace('\\', '/')
    adb = ['adb'] + (['-s', serial] if serial else [])
    try:
        hdr = subprocess.check_output(adb + ['exec-out', f'dd if={shlex.quote(dev_path)} bs=1 count=4096 2>/dev/null'], timeout=5)
        if len(hdr) < 0x40 or hdr[:2] != b'MZ': return None
        pe_off = struct.unpack_from('<I', hdr, 0x3c)[0]
        if pe_off + 24 > len(hdr) or hdr[pe_off:pe_off+4] != b'PE\0\0': return None
        _, nsec, _, _, _, opt_sz, _ = struct.unpack_from('<HHIIIHH', hdr, pe_off + 4)
        sec_off = pe_off + 24 + opt_sz
        foff = None
        for i in range(nsec):
            so = sec_off + i * 40
            if so + 40 > len(hdr): break
            vsz, va, rsz, rp = struct.unpack_from('<4I', hdr, so + 8)
            if va <= rva < va + max(vsz, rsz):
                foff = rp + (rva - va)
                break
        if foff is None: return None
        raw = subprocess.check_output(adb + ['exec-out', f'dd if={shlex.quote(dev_path)} bs=1 skip={foff} count=16 2>/dev/null'], timeout=5)
        return raw.hex(' ') if raw else None
    except Exception:
        return None

stop_point = None
wine_lines = [l.split('wine_stderr: ', 1)[1] for l in log_txt.splitlines() if 'wine_stderr: ' in l]
wine_txt = '\n'.join(wine_lines)
# Nonfatal DXGI/SEH diagnostics before an intentional stop are not a stop point.
if stop_trigger in ('process_exit', 'process_exit_or_crash'):
    # 1. Illegal instruction / SEH exception (prioritize c000001d/c0000096/c0000094 over c0000005)
    m_ill = (re.search(r'dispatch_exception code=(c000001d|c0000096|c0000094)\b[^\n]*addr=([0-9a-fA-F]+)', wine_txt)
             or re.search(r'dispatch_exception code=(c0000005)\b[^\n]*addr=([0-9a-fA-F]+)', wine_txt))
    m_rip = re.search(r'dispatch_exception\s+rip=([0-9a-fA-F]+)', wine_txt[m_ill.start():m_ill.start()+400]) if m_ill else None
    if m_ill:
        code = '0x' + m_ill.group(1).lower()
        rip = int(m_rip.group(1), 16) if m_rip else int(m_ill.group(2), 16)
        mod = find_module(rip)
        sp = {'kind': 'seh_exception', 'code': code, 'rip': hex(rip)}
        if mod:
            rva = rip - mod[0]
            sp.update(module=mod[1], win_path=mod[2], base=hex(mod[0]), rva=hex(rva))
            ib = read_insn_bytes_ro(mod[2], rva)
            if ib: sp['insn_bytes'] = ib
        stop_point = sp
    else:
        # 2. Missing DLL / c0000135 (ignore benign syswow64\\rundll32.exe on ARM64X), UE fatal, launcher/DXVK/Wine errors
        non_wow = '\n'.join(l for l in wine_lines if 'syswow64' not in l.lower())
        for kind, src, pat in [
            ('missing_dll', non_wow, r'[^\n]*(?:import_dll|Library\s+\S+\s+not found|failed to load|could not load|c0000135)[^\n]*'),
            ('ue_fatal', non_wow, r'[^\n]*LowLevelFatalError[^\n]*'),
            ('launcher_error', log_txt, r'(?:Session failed:|FATAL EXCEPTION|Fatal signal \d+)[^\n]*'),
            ('dxvk_error', non_wow, r'(?:^|\n)err:\s*(?:Dxvk|D3D11|DXGI|Vulkan)[^\n]*'),
            ('wine_error', non_wow, r'(?:^|\n)[0-9a-f]{4}:err:[^\n]*'),
        ]:
            mm = re.search(pat, src, re.I)
            if mm:
                stop_point = {'kind': kind, 'message': mm.group(0).strip()[:240]}
                break

avc_cnt = sum('avc: denied' in l and 'untrusted_app' in l for l in log_txt.splitlines())
fatal = exit_code in (134, 139) or bool(re.search(r'FATAL EXCEPTION|Fatal signal (6|11)|Session failed:', log_txt))
ps_lines = [l for l in ps_txt.splitlines() if l.strip()]
selinux_ok = bool(ps_lines) and all(l.startswith('u:r:untrusted_app') for l in ps_lines)

out = {
    'preset': preset,
    'exec_line': m_exec.group(1).strip() if m_exec else '',
    'stop_trigger': stop_trigger,
    'exit_code': exit_code,
    'observed_ms': observed_ms,
    'launcher_pid': target_pid,
    'wine_pid': wine_pid,
    'telemetry_samples': len(tels),
    'jit_hits': max_int('jit_hits'),
    'jit_blocks_compiled': max_int('jit_blocks_compiled'),
    'aot_hits': max_int('aot_hits'),
    'stage1_steps': max_int('stage1_steps'),
    'frames_presented': max_int('frames_presented'),
    'fps': float(last.get('fps', 0.0)) if last else 0.0,
    'p50_ms': float(last.get('p50_ms', 0.0)) if last else 0.0,
    'p99_ms': float(last.get('p99_ms', 0.0)) if last else 0.0,
    'low_1pct_fps': float(last.get('low_1pct_fps', 0.0)) if last else 0.0,
    'rss_mb': max_flt('rss_mb'),
    'wine_child_maxrss_mb': wine_maxrss_mb,
    'thermal_headroom': float(last.get('thermal_headroom', -1.0)) if last else -1.0,
    'wine_pinned_threads': max_int('wine_pinned_threads'),
    'launcher_avc_denial_count': avc_cnt,
    'pcm_frames_received': max_int('pcm_frames_received'),
    'aaudio_callbacks': max_int('aaudio_callbacks'),
    'aaudio_underrun_count': max_int('aaudio_underrun_count'),
    'maps_scan_ok': maps_ok,
    'wine_maps_scan_ok': wine_ok,
    'aotx_wx_count': max_int('aotx_wx_count'),
    'total_wx_count': max_int('total_wx_count') if maps_ok else None,
    'wine_total_wx_count': max_int('wine_total_wx_count') if wine_ok else None,
    'selinux_untrusted_app_ok': selinux_ok,
    'fatal_crash': fatal,
    'dxvk_initialized': dxvk_ok,
    'dxvk_version': version[1] if version else None,
    'present_observed': max_int('frames_presented') > 0,
    'first_stop_point': stop_point,
    'artifacts': {
        'log': str(base.with_suffix('.log')),
        'player': str(base.with_suffix('.Player.log')) if preset == 'tld' else None,
        'dxvk': str(base.with_suffix('.dxvk')),
        'ps': str(base.with_suffix('.ps')),
        'screencap': str(base.with_suffix('.png')),
    },
}
sfile = pathlib.Path(f'{base_str}_summary.json')
sfile.write_text(json.dumps(out, indent=2) + '\n', encoding='utf-8')
print(json.dumps(out, indent=2))
PY
    summary_files+=("${base}_summary.json")
done

python3 - "$work/${phase}_w82b_summary.json" "${summary_files[@]}" <<'PY'
import json, pathlib, sys
out_path = pathlib.Path(sys.argv[1])
combined = {'phase': out_path.stem, 'results': {}}
for p in sys.argv[2:]:
    d = json.loads(pathlib.Path(p).read_text(encoding='utf-8'))
    combined['results'][d['preset']] = d
out_path.write_text(json.dumps(combined, indent=2) + '\n', encoding='utf-8')
print(f'Wrote combined summary: {out_path}')
for p, r in combined['results'].items():
    if (r['fatal_crash'] or not r['selinux_untrusted_app_ok'] or r['total_wx_count'] != 0 or r['wine_total_wx_count'] != 0 or
        f'/prefix_{p} ' not in r['exec_line'] or f'/dxvk_cache_{p} ' not in r['exec_line']):
        raise SystemExit(f'{p}: crash or missing/failed isolation/W^X evidence')
PY
