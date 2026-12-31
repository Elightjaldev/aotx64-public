#!/usr/bin/env bash
# From repo root after --apk: w8_1_live.sh [--explorer-only] (debug, not full acceptance).
# W81_TAP_X and W81_TAP_Y override physical screen pixels. Default: Wine Start at (30,706) in 1280x720 FIT.
# Evidence in target/w81: live_w81_explorer.png, live_w81_explorer_after.png,
# live_w81_summary.json, raw telemetry, process snapshots and logcat.
set -euo pipefail
export LC_ALL=C.UTF-8
work=target/w81 pkg=dev.aotx64.launcher debug=${W81_EXPLORER_ONLY:-0}
apk=$work/aotx64-launcher-debug.apk base=$work/live_w81 log=$work/live_w81_logcat.log
if [[ ${1:-} == --explorer-only ]]; then debug=1; shift; fi
[[ $# == 0 && $debug =~ ^[01]$ && -s $apk ]] || { echo "Expected $apk and [--explorer-only]" >&2; exit 2; }
dev=(adb); [[ -z ${ANDROID_SERIAL:-} ]] || dev+=(-s "$ANDROID_SERIAL")
installed=0 logger='' uid_app='' first_pid='' stage=preflight
shell() { "${dev[@]}" shell "$@" | tr -d '\r'; }
control() { shell am broadcast -a "$pkg.ACTION_CONTROL" -p "$pkg" --es cmd "$@" >/dev/null; }
shot() { "${dev[@]}" exec-out screencap -p > "${base}_$1.png"; }
launch() {
    shell am start -W --activity-single-top -n "$pkg/.MainActivity" --es aotx.preset "$1" >&2
    local pid; pid=$(shell pidof "$pkg"); [[ $pid =~ ^[0-9]+$ ]]
    if [[ -z $first_pid ]]; then
        first_pid=$pid; uid_app=$(shell ps -A | awk -v p="$pid" '$2==p {print $1}')
        [[ -n $uid_app ]]
    fi
    [[ $pid == "$first_pid" ]]
}
processes() { shell ps -A -Z | awk -v u="$uid_app" '$2==u' > "${base}_ps_$1.txt"; }
stop_session() {
    local i ps; stage=stop_$1; control stop
    for ((i=0;i<60;i++)); do
        sleep 0.25
        [[ $(grep -c session_stopped "$log" || :) -ge $1 ]] || continue
        ps=$(shell ps -A | awk -v u="$uid_app" -v p="$first_pid" '$1==u && $2!=p')
        if [[ -z $ps && $(shell pidof "$pkg") == "$first_pid" ]]; then return 0; fi
    done
    echo "Session $1 teardown failed" >&2; return 1
}

# Only accept new, live samples from this session (never paused or post-stop records).
poll() {
    local offset i; stage=$2; offset=$(wc -c < "$log")
    for ((i=0;i<90;i++)); do
        kill -0 "$logger"; control telemetry; sleep 0.4
        if grep -F 'Session failed:' "$log" >&2; then return 1; fi
        if python3 - "$log" "$offset" "$1" "$2" "$base" <<'PY'
import json, sys
log, offset, session, kind, base = sys.argv[1:]
with open(log,'rb') as f:
    f.seek(int(offset))
    lines = f.readlines()
for line in reversed(lines):
    try: t = json.loads(line[line.index(b'{'):])
    except ValueError: continue
    if t.get('session') != int(session) or not t.get('running') or t.get('paused',True): continue
    if t.get('frames_presented',0) < (10 if kind=='dx11' else 1): continue
    if kind in ('hq','resume','relaunch') and not (t.get('upscaler_mode')==2 and t.get('upscaler_vulkan_active')): continue
    if kind in ('resume','relaunch') and not t.get('wine_maps_scan_ok'): continue
    if kind=='relaunch':
        restart = json.load(open(base+'_restart.json'))
        if t['upscaler_frames_presented'] <= restart['upscaler_frames_presented']: continue
    if kind=='resume' and (t['pause_count'],t['resume_count']) != (1,1): continue
    # Preserve the latest sample even when the acknowledgement never arrives.
    with open(base+'_'+kind+'.json','w') as f: json.dump(t,f,indent=2)
    if kind=='after':
        before = json.load(open(base+'_before.json'))
        if t.get('win32_input_delivered',0) <= before.get('win32_input_delivered',0): break
        if t['frames_presented'] <= before['frames_presented']: break
    sys.exit(0)
sys.exit(1)
PY
        then return 0; fi
    done
    echo "Timeout: session $1 ($2)" >&2
    if [[ $2 == after ]]; then shot explorer_after; fi
    return 1
}

finish() {
    local rc=$? clean=SKIP packages paths ws tmp
    trap - EXIT; set +e
    if (( installed )); then
        control stop 2>/dev/null; sleep 0.5; clean=PASS
        shell am force-stop "$pkg" || clean=FAIL
        "${dev[@]}" uninstall "$pkg" >&2 || clean=FAIL
        packages=$(shell pm list packages "$pkg") || clean=FAIL
        paths=$(shell pm path "$pkg") || [[ $? == 1 ]] || clean=FAIL
        ws=$(shell ps -A -o NAME,ARGS | awk '/wineserver|libwine_wineser/') || clean=FAIL
        tmp=$(shell "find /data/local/tmp -maxdepth 1 -name 'aotx_*' -print") || clean=FAIL
        [[ -z $packages && -z $paths && -z $ws && -z $tmp ]] || clean=FAIL
        printf 'packages=%s\npm_path=%s\nwineserver=%s\naotx_tmp=%s\n' "$packages" "$paths" "$ws" "$tmp" > "${base}_cleanup.txt"
    fi
    if [[ -n $logger ]]; then kill "$logger" 2>/dev/null || rc=1; wait "$logger" 2>/dev/null; fi
    python3 - "$base" "$debug" "$rc" "$stage" "$clean" "$first_pid" <<'PY'
import json, pathlib, re, sys
base, debug, rc, stage, clean, pid = sys.argv[1:]
def file(name): return pathlib.Path(base+'_'+name)
def sample(name): return json.loads(file(name+'.json').read_text())
def require(ok, label):
    if not ok: raise ValueError(label)
out = dict(task='W8-1', status='FAIL', cleanup=clean, stage=stage, dx11='SKIP' if int(debug) else 'FAIL')
try:
    require(rc=='0','failed at '+stage+' (exit '+rc+')')
    from PIL import Image, ImageChops, ImageStat
    log = file('logcat.log').read_text(errors='replace')
    out['fatal_crash'] = bool(re.search(r'FATAL EXCEPTION|Fatal signal \d+|Session failed:',log))
    out['avc_denial_count'] = sum('avc: denied' in l and 'untrusted_app' in l for l in log.splitlines())
    events = []
    for line in log.splitlines():
        try: events.append(json.loads(line[line.index('{'):]))
        except ValueError: pass
    for e in events:
        if 'frames_presented' in e and 'maps_scan_ok' in e:
            require(e['aotx_wx_count']==e['total_wx_count']==e['wine_total_wx_count']==0, 'W^X observed')
    def verify(t, name, wine):
        ps = file('ps_'+name+'.txt').read_text().splitlines()
        require(any(wine in line for line in ps) and all(line.startswith('u:r:untrusted_app') for line in ps), name+' SELinux/Wine')
        require(any(int(line.split()[2])==t['bridge_pid'] for line in ps), name+' bridge not running')
        require(t['pid']==int(pid) and t['maps_scan_ok'] and t['aotx_wx_count']==t['total_wx_count']==0, name+' PID/W^X')
    if not int(debug):
        start,hq,t,r = map(sample,('dx11','hq','resume','relaunch'))
        active = [e for e in events if e.get('session')==1 and e.get('frames_presented',0)>0
                  and not e['paused'] and e['pause_count']==0 and e['upscaler_vulkan_active']]
        baseline = active[0]['upscaler_swapchain_recreates']
        delta = max(e['upscaler_swapchain_recreates'] for e in active if e['upscaler_mode']==2)-baseline
        csv = next(e for e in events if e.get('event')=='csv_export' and e.get('action')=='stop')
        same = t['pid']==r['pid']==int(pid) and t['child_pid']!=r['child_pid']
        out.update(scenario_a=t, relaunch=r, relaunch_same_pid_ok=same, csv_export=csv,
                   drawer_aspect_swapchain_recreates_delta=delta)
        require(any(e.get('event')=='ipc_selftest' and e.get('ok') for e in events), 'IPC selftest')
        for a in (start,hq,t,r):
            verify(a,'a' if a is not r else 'relaunch','wineserver')
            require(a['launch_mode']==0 and a['child_pid']>0, 'DX11 child')
        for a in (t,r):
            require(a['wine_maps_scan_ok'] and a['wine_total_wx_count']==0, 'Wine W^X')
            require(a['upscaler_mode']==2 and a['render_preset']==2 and a['upscaler_vulkan_active'] and a['upscaler_pipelines_ready'], 'SGSR 1 HQ')
        require(same and delta==0 and start['upscaler_vulkan_active'], 'relaunch or swapchain')
        require(hq['pause_count']==0 and hq['upscaler_frames_presented']>start['upscaler_frames_presented'], 'HQ frames')
        require(csv['ok'] and csv['bytes']>0 and csv['lines']>=2 and 'ts_ms,fps' in csv['header'].lower() and '/benchmarks/' in csv['path'], 'CSV')
        require(t['w7_2b_input_drain_ok'] and t['win32_input_delivered']>=1024 and t['win32_input_failed']==t['input_dropped']==0, 'input drain')
        require(t['w7_2b_aaudio_live_ok'] and t['w7_2b_audio_shm_pcm_ok'], 'AAudio/SHM PCM')
        require(t['w7_2b_driver_fallback_ok'], 'driver fallback')
        for name in ['hud_'+str(i) for i in range(5)]+['drawer_open','aspect_after']:
            with Image.open(file(name+'.png')) as im: im.load()
        out['dx11']='PASS'
    b, exp = sample('before'), sample('after')
    geo = sample('geometry'); out.update(scenario_b=exp, explorer_before=b, geometry=geo)
    images = [Image.open(file(n+'.png')).convert('RGB') for n in ('explorer','explorer_after')]
    require(images[0].size==images[1].size, 'screen size changed')
    crops = [im.crop(geo['crop']) for im in images]
    stats = [ImageStat.Stat(c) for c in crops]
    # Compare the Start menu area above the taskbar, not the tap marker or clock.
    regions = [im.crop(geo['menu_crop']) for im in images]
    mae = sum(ImageStat.Stat(ImageChops.difference(*regions)).mean)/3
    out.update(rgb_mean=[s.mean for s in stats], rgb_stddev=[s.stddev for s in stats], mae=mae)
    require(all(max(s.mean)>0 and max(s.stddev)>0 for s in stats), 'black or uniform desktop')
    require(mae>0,'unchanged desktop')
    require(exp['win32_input_failed']==exp['input_dropped']==0,'input loss')
    for a in (b,exp):
        verify(a,'b','explorer')
        require(a['upscaler_aspect_mode']==0 and a['mouse_mode']==0, 'expected FIT and direct input')
        require(a['launch_mode']==1 and a['frames_presented']>0 and (a['frame_width'],a['frame_height'])==(1280,720), 'Explorer frames')
        require(a['drive_d_mounted'] and a['drive_d_symlink']==a['drive_d_path']=='/data/data/dev.aotx64.launcher/files/games', 'D: link')
    require(exp['child_pid']==b['child_pid'] and exp['win32_input_delivered']>b.get('win32_input_delivered',0)>=0, 'Win32 input')
    require(not out['fatal_crash'] and not out['avc_denial_count'], 'crash or AVC denial')
    require(clean=='PASS','cleanup')
    out.update(input_visual_change_ok=True, win32_input_delivered=exp['win32_input_delivered'])
    out['status']='DEBUG_PASS' if int(debug) else 'PASS'
except Exception as error:
    out['error']=repr(error)
file('summary.json').write_text(json.dumps(out,indent=2)+'\n')
print(json.dumps(out)); sys.exit(int(out['status']=='FAIL'))
PY
    exit $?
}
trap finish EXIT
trap 'exit 130' INT TERM HUP
python3 -c 'from PIL import Image, ImageChops, ImageStat'
[[ $(shell getprop ro.product.model) == RMX5051 ]]
packages=$(shell pm list packages -u "$pkg")
[[ -z $packages ]] || { echo 'Refusing to overwrite an existing launcher' >&2; exit 1; }
"${dev[@]}" install --no-incremental "$apk" >&2; installed=1
shell input keyevent KEYCODE_WAKEUP
since=$(shell 'date +"%m-%d %H:%M:%S.%3N"')
"${dev[@]}" logcat -T "$since" -v time AOTX_W7_2A:V AndroidRuntime:E DEBUG:I auditd:I '*:S' > "$log" 2>&1 & logger=$!
probe=dx11_window_probe
hq() { control upscaler --ei mode 2 --ef sharpness 0.6 --ei preset 2; sleep 0.5; }
if (( !debug )); then
    stage=launch_dx11; launch "$probe"
    for ((i=0;i<90;i++)); do grep -Fq '"event":"start_session"' "$log" && break; sleep 0.4; done
    control ipc_selftest; poll 1 dx11; processes a
    for ((i=0;i<40;i++)); do grep -Fq '"event":"ipc_selftest"' "$log" && break; sleep 0.25; done
    control audio_selftest; sleep 1; control driver_selftest; sleep 0.8
    for h in 0 1 2 3 4; do control hud_mode --ei mode "$h" --ei alpha 65; sleep 0.45; shot "hud_$h"; done
    control csv_start; sleep 1.5; control csv_stop; sleep 0.5
    control telemetry; control drawer --ez open true; sleep 0.45; shot drawer_open; hq
    for a in 1 2 3 4 5 0; do control aspect --ei mode "$a"; sleep 0.3; done
    shot aspect_after; control drawer --ez open false; sleep 0.35; poll 1 hq
    shell input keyevent KEYCODE_HOME; sleep 1.2; launch "$probe"; sleep 1.2; poll 1 resume; stop_session 1
    stage=relaunch_dx11; launch "$probe"; poll 2 restart; processes relaunch; hq; poll 2 relaunch; stop_session 2
fi

stage=launch_explorer; session=$((3-2*debug)); launch wine_explorer; poll "$session" desktop
control hud_off; control drawer --ez open false; control aspect --ei mode 0
control input_preset --ei preset 0 --ei mouse_mode 0; sleep 1.5
processes b; poll "$session" before; shot explorer
coords=$(python3 - "$base" "${W81_TAP_X:-}" "${W81_TAP_Y:-}" <<'PY'
import json, sys
from PIL import Image
base,x,y = sys.argv[1:]
w,h = Image.open(base+'_explorer.png').size
s = min(w/1280,h/720); left,top = (w-round(1280*s))//2,(h-round(720*s))//2
tap = [int(x) if x else left+round(30*s), int(y) if y else top+round(706*s)]
if not (0<=tap[0]<w and 0<=tap[1]<h): raise ValueError('tap outside screen')
# Left desktop strip includes Start and its menu, not the top HUD, bars or bottom overlay buttons (x>=19%).
crop = [left+round(6*s),top+round(110*s),min(left+round(210*s),int(w*.18)),top+round(714*s)]
if crop[2]<=crop[0]: raise ValueError('unexpected viewport')
menu = [crop[0],top+round(360*s),crop[2],top+round(670*s)]
with open(base+'_geometry.json','w') as f: json.dump(dict(screen=[w,h],tap=tap,crop=crop,menu_crop=menu),f)
print(*tap)
PY
)
read -r x y <<< "$coords"
stage=tap; shell input tap "$x" "$y"; sleep 1
poll "$session" after
shot explorer_after; stop_session "$session"; stage=verify
