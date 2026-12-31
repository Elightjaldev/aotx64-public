#!/usr/bin/env bash
# Offline. Staged third-party files are read in place or sent directly to adb.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../../.."
export CARGO_NET_OFFLINE=true LC_ALL=C.UTF-8
native=crates/runtime-core/native
arm=target/native-arm64
work=target/w52c
stage=${AOTX_W52_STAGING_DIR:-$HOME/aotx64_staging/w52}
case ${1:-} in
    ''|--probe|--inventory|--host-asan|--live) ;;
    *) echo "usage: $0 [--probe|--inventory|--host-asan|--live]" >&2; exit 2 ;;
esac
mkdir -p "$work" "$arm"

implib() {
    local lib=$1
    shift
    { echo "LIBRARY $lib.dll"; echo EXPORTS; printf '%s\n' "$@"; } > "$work/$lib.def"
    lld-link /lib /machine:x64 /def:"$work/$lib.def" /out:"$work/$lib.lib"
}
probe=$work/dx11_window_probe
build_probe() {
    local headers=${AOTX_WIN_HEADERS:-/usr/lib/zig/libc/include/any-windows-any}
    if [[ ! -f $headers/d3d11.h ]]; then headers=/usr/x86_64-w64-mingw32/include; fi
    [[ -f $headers/d3d11.h ]] || { echo 'Missing local MinGW headers (AOTX_WIN_HEADERS)' >&2; exit 1; }
    implib kernel32 GetStdHandle WriteFile GetModuleHandleW QueryPerformanceFrequency \
        QueryPerformanceCounter ExitProcess
    implib user32 RegisterClassExW CreateWindowExW ShowWindow SetWindowPos UnregisterClassW \
        DefWindowProcW DestroyWindow PostQuitMessage PeekMessageW TranslateMessage DispatchMessageW WaitMessage
    implib d3d11 D3D11CreateDeviceAndSwapChain
    clang --target=x86_64-w64-windows-gnu -isystem "$headers" -Wall -Wextra -Werror \
        -ffreestanding -funwind-tables -O1 -mno-avx -mno-sse3 -c "$native/w5_2_dx11_probe_src.c" -o "$probe.obj"
    # Flat image for W5-2b registration: RVAs equal file offsets before IAT binding.
    lld-link /machine:x64 /entry:mainCRTStartup /subsystem:console /nodefaultlib /timestamp:0 \
        /base:0x40000000 /fixed /filealign:4096 /out:"$probe.exe" "$probe.obj" \
        "$work"/{kernel32,user32,d3d11}.lib
    cargo build --offline --locked -q -p cli
    target/debug/recomp-cli compile "$probe.exe" --compact-map --preserve-flags \
        -o "$probe.aot" --stats-json | tee "$work/compile.json"
    target/debug/recomp-cli verify-map "$probe.aot" --format json | tee "$work/verify.json"
    bash scripts/gates/g3_determinism.sh --artifact dx11_window_probe.aot --command \
        '"$REPO_ROOT/target/debug/recomp-cli" compile "$REPO_ROOT/target/w52c/dx11_window_probe.exe" --compact-map --preserve-flags -o "$ARTIFACT"; cmp "$ARTIFACT" "$REPO_ROOT/target/w52c/dx11_window_probe.aot"' | tee "$work/g3.log"
}
if [[ ${1:-} != --inventory ]]; then build_probe; fi
[[ ${1:-} != --probe ]] || exit 0
revision=26.3.11579264
for ndk in "${ANDROID_NDK_HOME:-}" "${ANDROID_NDK_ROOT:-}" \
           "${ANDROID_HOME:-$HOME/Android/Sdk}/ndk/$revision" "${ANDROID_SDK_ROOT:-$HOME/Android/Sdk}/ndk/$revision" \
           "$HOME/Android/Sdk/ndk/$revision" /opt/android-sdk/ndk/$revision; do
    tc=$ndk/toolchains/llvm/prebuilt/linux-x86_64
    [[ -x $tc/bin/clang ]] && grep -Fxq "Pkg.Revision = $revision" "$ndk/source.properties" && break
    tc=''
done
[[ $tc ]] || { echo "Missing NDK $revision" >&2; exit 1; }
common=(-std=gnu11 -Wall -Wextra -Werror -fPIC -fvisibility=hidden -ffunction-sections -fdata-sections)
bridge=$native/w5_2_wine_bridge.c
lib=libaotx_w5_2_wine_bridge.so
exe=w5_2c_runner
host=$work/host
mkdir -p "$host/include"
ln -sfn "$tc/sysroot/usr/include/vulkan" "$host/include/vulkan"
# Use W5-2a's own shader build rather than tracking duplicate SPIR-V, and
# reuse only its production ICD and WSI objects in the Android library.
bash "$native/build_w5_2a_runner.sh" > "$work/w52a-build.log" 2>&1 || { tail "$work/w52a-build.log"; exit 1; }
san=(-O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer
     -I"$host/include" -Itarget/w52)
export ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1
clang "${common[@]}" "${san[@]}" -shared "$bridge" "$native"/w5_2_{icd,wsi}.c -ldl -o "$host/$lib"
clang "${common[@]}" "${san[@]}" -DW52C_RUNNER "$bridge" -L"$host" -laotx_w5_2_wine_bridge \
    -Wl,-rpath,'$ORIGIN' -o "$host/$exe"
if [[ ${1:-} != --inventory ]]; then
    clang "${common[@]}" "${san[@]}" -pthread -shared -Wl,--gc-sections \
        "$native"/{w4_1_interp,w4_2_vmem,w4_2_mt,w5_2_hodll64}.c -o "$host/libaotx_hodll64.so"
    clang "${san[@]}" -fPIC -shared -DW5_2_MOCK_ICD "$native/w5_2_runner.c" -o "$host/mock-icd.so"
    "$host/$exe" --host-asan "$host/libaotx_hodll64.so" "$host/mock-icd.so" "$probe.exe" | tee "$work/host.log"
fi

build_arm() {
    local cc=$tc/bin/clang
    local opts=(--target=aarch64-linux-android21 -ffixed-x18 -O2 "${common[@]}")
    local ld=(-Wl,-z,max-page-size=16384 -Wl,-z,noexecstack -Wl,-z,now -Wl,-z,defs -Wl,--gc-sections)
    bash "$native/build_w5_2b_runner.sh" > "$work/w52b-build.log" 2>&1 || { tail "$work/w52b-build.log"; exit 1; }
    "$cc" "${opts[@]}" -c "$bridge" -o "$arm/w5_2_wine_bridge.o"
    "$cc" "${opts[@]}" -DW52C_RUNNER -c "$bridge" -o "$arm/$exe.o"
    "$cc" "${opts[@]}" "${ld[@]}" -shared -Wl,-soname,"$lib" "$arm"/w5_2_{wine_bridge,icd,wsi}.o \
        -ldl -o "$arm/$lib"
    "$cc" "${opts[@]}" "${ld[@]}" -pie "$arm/$exe.o" -L"$arm" -laotx_w5_2_wine_bridge -ldl -o "$arm/$exe"
    # Full emitted range, including deopt tails and padding, disassembled as code.
    python3 - "$probe" "$tc/bin" > "$work/emitted.S" <<'PY'
import pathlib, struct, hashlib, subprocess, re, sys
name, tools=sys.argv[1:]
pe=pathlib.Path(name+'.exe').read_bytes()
aot=pathlib.Path(name+'.aot').read_bytes()
def u32(data,off): return struct.unpack_from('<I',data,off)[0]
nt=u32(pe,60)
assert pe[nt:nt+6]==b'PE\0\0\x64\x86' and pe[nt+24:nt+26]==b'\x0b\x02'
assert len(pe)==u32(pe,nt+80)==u32(aot,56) and u32(aot,48)==0x40000000
for s in range(nt+264,nt+264+40*int.from_bytes(pe[nt+6:nt+8],'little'),40):
    assert u32(pe,s+12)==u32(pe,s+20)
assert hashlib.sha256(pe).digest()==aot[16:48] and (u32(aot,12)&0x19)==0x19
assert u32(aot,88)>0 and u32(aot,u32(aot,80)+8)==0x1000
exp=subprocess.check_output([tools+'/llvm-readobj','--coff-exports',name+'.exe'],text=True)
assert re.search(r'Name: probe_frame_budget\s+RVA: 0x1000\b',exp),exp
off,n=struct.unpack_from('<QQ',aot,64)
assert off%16384==n%16384==0 and 0<n<=len(aot)-off
print('.text')
for word, in struct.iter_unpack('<I',aot[off:off+n]): print('.inst %#x' % word)
PY
    "$cc" "${opts[@]}" -c "$work/emitted.S" -o "$arm/w5_2c_emitted_check.o"
    local scans=()
    for elf in w5_2_wine_bridge.o "$lib" w5_2c_emitted_check.o "$exe.o" "$exe" w5_2_icd.o w5_2_wsi.o libaotx_hodll64.so; do
        scans+=(--scan "$arm/$elf")
    done
    bash scripts/gates/g2_abi_audit.sh --require-scan "${scans[@]}" | tee "$work/g2.log"
    LC_ALL=C python3 - "$arm" "$lib" "$exe" <<'PY' | tee "$work/elf.log"
import re, subprocess, sys
arm,library,exe=sys.argv[1:]
for f in [library,exe]:
    path=arm+'/'+f
    data=subprocess.check_output(['readelf','-lWd',path],text=True)
    loads=[s.split() for s in data.splitlines() if s.strip().startswith('LOAD ')]
    stack=[s.split() for s in data.splitlines() if s.strip().startswith('GNU_STACK ')]
    assert loads and all(s[-1]=='0x4000' and not set('WE').issubset(''.join(s[6:-1])) for s in loads)
    assert len(stack)==1 and stack[0][6:-1]==['RW']
    deps=set(re.findall(r'\(NEEDED\).*?\[(.*?)\]',data))
    assert deps and deps <= {'libc.so','libdl.so'} | ({library} if f==exe else set()),deps
    if f==library:
        exports=subprocess.check_output(['nm','-D','--defined-only',path],text=True).splitlines()
        assert exports and all(s.split()[-1].startswith('aotx_wine_') for s in exports), exports
    print('PASS',f,'LOAD=0x4000 GNU_STACK=RW NEEDED='+','.join(sorted(deps)))
PY
}
if [[ ${1:-} != --inventory ]]; then build_arm; fi

# Read-only staging inventory. A normal layout is wine/{bin,lib,share}/...,
# dxvk-arm64ec/{d3d11,dxgi}.dll, plus optional driver and reference DLLs.
# Neither an emulator nor a Wine Android display driver is supplied here.
# The staged Wine build must consume the Unix bridge API (see the header).
python3 - "$stage" "$work" "$host/$exe" "$arm" "$lib" "$exe" "${1:-}" <<'PY'
import hashlib, json, os, re, shlex, signal, subprocess, sys, tarfile
from pathlib import Path
root, work, checker, arm = map(Path, sys.argv[1:5])
lib, exe, mode = sys.argv[5:]
root=root.resolve()

def save(name, value):
    (work/name).write_text(json.dumps(value,indent=2,ensure_ascii=False)+'\n')

def digest(f):
    with f.open('rb') as stream:
        return hashlib.file_digest(stream,'sha256').hexdigest()

def role(name):
    if name in ('wine','wine64','hangover','wine-arm64ec','wine64-arm64ec'): return 'wine'
    if name in ('wineserver','wineserver64','ntdll.so','libwine.so','win32u.so','wineandroid.drv.so'):
        return 'wine_support'
    if name=='ntdll.dll': return 'ntdll'
    if name in ('d3d11.dll','dxgi.dll'): return name[:-4]
    if name=='libvklayer_khronos_validation.so': return 'validation'
    if name.endswith('.so') and ('freedreno' in name or 'turnip' in name): return 'turnip'
    if name.endswith(('.dll','.so')):
        for ref in ('fex','box64','armor'):
            if ref in name: return ref
    return None

def inspect(f, slot):
    item={'role':slot,'path':str(f.relative_to(root)),'size':f.stat().st_size,'sha256':digest(f)}
    if not item['size']:
        return dict(item,status='REJECT (empty_file)')
    b=json.loads(subprocess.check_output([checker,'--inspect',f]))
    item.update(b)
    with f.open('rb') as src: magic=src.read(4)
    if magic==b'\x7fELF':
        d=subprocess.run(['readelf','-dW',f],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,errors='replace')
        item.update(readelf_d=d.stdout.splitlines(),readelf_rc=d.returncode,
                    needed=re.findall(r'\(NEEDED\).*?\[(.*?)\]',d.stdout))
    if slot in ('d3d11','dxgi','ntdll'):
        if not b['arm64ec']:
            reason='x86_64_dll_rejected' if b['machine']=='0x8664' else 'not_arm64ec'
            return dict(item,status='REJECT ('+reason+')')
        if slot!='ntdll':
            target='D3D11CreateDeviceAndSwapChain' if slot=='d3d11' else 'CreateDXGIFactory1'
            exports=subprocess.run(['llvm-readobj','--coff-exports',f],text=True,errors='replace',capture_output=True)
            if exports.returncode or not re.search(r'Name: '+target+r'\b',exports.stdout):
                return dict(item,status='REJECT (missing_export_'+target+')')
            item['export']=target
    elif slot in ('box64','fex','armor') and b['dll'] and (b['arm64ec'] or b['machine']=='0xaa64'):
        pass
    elif b['glibc'] or 'libc.so.6' in item.get('needed',[]):
        return dict(item,status='SKIP (libc_mismatch_glibc_vs_bionic)')
    elif not b['elf'] or b['machine']!='0x00b7' or not b['bionic'] or item['readelf_rc']:
        return dict(item,status='REJECT (not_aarch64_bionic)')
    return dict(item,status='eligible')

candidates=[]
ignored=[]
if root.is_dir():
    for path in sorted(root.rglob('*')):
        slot=role(path.name.lower())
        if not slot: continue
        real=path.resolve()
        if not real.is_relative_to(root) or not path.is_file():
            ignored.append(str(path.relative_to(root)))
            continue
        row=inspect(real,slot)
        row['path']=str(path.relative_to(root))
        candidates.append(row)

def eligible(slot):
    return [root/e['path'] for e in candidates if e['role']==slot and e['status']=='eligible']

def layout(loader):
    return loader.parent.parent if loader.parent.name=='bin' else loader.parent

def compatible(loader):
    tree=layout(loader)
    runtime=[row for row in candidates if (root/row['path']).is_relative_to(tree)]
    for row in runtime:
        if row['role']=='wine_support' and row.get('machine')=='0x00b7' and row.get('glibc'): return False
    # A pure AMD64 ntdll does not provide ARM64EC. A bundled/embedded ntdll
    # can only be verified in the live test, never inferred from the name.
    ntdll=[row for row in runtime if row['role']=='ntdll']
    return not ntdll or any(row.get('arm64ec') for row in ntdll)

loaders=[p for p in eligible('wine') if compatible(p)]
selected={}
if loaders: selected['wine']=loaders[0]
for d in eligible('d3d11'):
    pair=next((x for x in eligible('dxgi') if x.parent==d.parent),None)
    if pair:
        selected.update(d3d11=d,dxgi=pair)
        break
for slot in ('turnip','validation','fex','box64','armor'):
    options=eligible(slot)
    if options: selected[slot]=options[0]

mismatch=any(row['role'] in ('wine','wine_support') and 'libc_mismatch' in row['status'] for row in candidates)
statuses={}
for slot in ('wine','d3d11','dxgi','turnip','validation','fex','box64','armor'):
    if slot in selected: statuses[slot]='eligible'
    elif slot=='wine' and mismatch: statuses[slot]='SKIP (libc_mismatch_glibc_vs_bionic)'
    elif any(c['role']==slot for c in candidates): statuses[slot]='SKIP (no_compatible_'+slot+')'
    else: statuses[slot]='SKIP ('+slot+'_missing)'
if not loaders: reason=statuses['wine']
elif 'dxgi' not in selected: reason='SKIP (dxvk_arm64ec_pair_missing_or_rejected)'
else: reason=None
inventory=dict(directory=str(root),exists=root.is_dir(),files=candidates,ignored=ignored,
               selected={k:str(v.relative_to(root)) for k,v in selected.items()},slots=statuses,
               wine_dx11=reason or 'eligible_for_live_attempt')
save('staging.json',inventory)
print(json.dumps({'staging':str(root),'exists':inventory['exists'],'slots':statuses}),flush=True)
if mode!='--live': sys.exit(0)

# Remote shell arguments are always quoted. Never stage via a repository
# directory. Only our unique run directory is removed, even on failure.
adb=['adb']+(['-s',os.environ['ANDROID_SERIAL']] if os.environ.get('ANDROID_SERIAL') else [])
def device(cmd,**kwargs):
    return subprocess.check_output(adb+['shell',cmd],text=True,errors='replace',**kwargs).strip()
def q(s): return shlex.quote(str(s))
def push(path,dest):
    subprocess.run(adb+['push',str(path),str(dest)],check=True,stdout=subprocess.DEVNULL)

def stage_runtime(loader):
    # Stream a self-contained Wine install tree. Resolve only in-tree file
    # aliases; never follow directory links into unrelated local installs.
    tree=layout(loader)
    paths=[]
    for f in sorted(tree.rglob('*')):
        rel=f.relative_to(tree)
        if rel.parts[0] not in ('bin','lib','lib64','share','etc','libexec') and f.parent!=tree: continue
        if f.parent==tree and f!=loader and not f.name.startswith(('wine','lib')): continue
        if not f.is_file() or not f.resolve().is_relative_to(tree): continue
        if role(f.name.lower()) in ('d3d11','dxgi','fex','box64','armor','turnip','validation'): continue
        paths.append(f)
    if loader not in paths: raise RuntimeError('No deployable Wine loader')
    with subprocess.Popen(adb+['shell','-T','cd '+q(remote)+'/wine && tar -xf -'],stdin=subprocess.PIPE) as proc:
        with proc.stdin,tarfile.open(fileobj=proc.stdin,mode='w|',dereference=True) as tar:
            for f in paths:
                tar.add(f,arcname=str(f.relative_to(tree)),recursive=False)
        if proc.wait(): raise RuntimeError('Wine staging failed')
    target=remote+'/wine/'+str(loader.relative_to(tree))
    device('chmod 700 '+q(target)+'; for x in '+remote+'/wine/bin/wineserver* '+remote+'/wine/wineserver*; do '
           'if [ -f "$x" ]; then chmod 700 "$x"; fi; done')
    return target

def run_external(loader,engine,profile):
    # The driver resolves AOTX_WINE_BRIDGE and calls open_env, bind, surface
    # and sample from the guest thread. Stock Wine that ignores the contract
    # cannot produce a bridge sample and is never credited as an AOTX run.
    key=engine+'-'+profile
    run=remote+'/'+key
    prefix=run+'/prefix'
    device('mkdir -p '+run+'/tmp '+prefix+' '+run+'/logs && cp '+remote+'/dx11_window_probe.* '+run+'/')
    for role_name in ('d3d11','dxgi'):
        push(selected[role_name],run+'/'+role_name+'.dll')
    wine=remote+'/wine'
    env={'WINEPREFIX':prefix,'WINEARCH':'win64','HOME':run,'TMPDIR':run+'/tmp',
         'PATH':wine+'/bin:'+wine+':/system/bin','LD_LIBRARY_PATH':':'.join([remote,run,wine+'/lib',
               wine+'/lib64',wine+'/lib/wine/aarch64-unix',wine+'/lib64/wine/aarch64-unix']),
         'WINEDLLOVERRIDES':'mscoree,mshtml,winemenubuilder.exe=;dxgi,d3d11=n',
         'WINEDEBUG':'-all,+loaddll','DXVK_LOG_LEVEL':'info','DXVK_LOG_PATH':run+'/logs',
         'AOTX_ICD_PROFILE':profile,'AOTX_ENGINE':engine,'AOTX_WINE_BRIDGE':remote+'/'+lib,
         'AOTX_DXGI':run+'/dxgi.dll','AOTX_D3D11':run+'/d3d11.dll',
         'AOTX_AOT_PATH':run+'/dx11_window_probe.aot','AOTX_HODLL64':remote+'/libaotx_hodll64.so'}
    if profile=='turnip':
        env['AOTX_TURNIP_SO']=run+'/turnip.so'
        push(selected[profile],env['AOTX_TURNIP_SO'])
    if engine!='aotx64':
        name=selected[engine].name
        push(selected[engine],run+'/'+name)
        env.update(HODLL64=name,AOTX_HODLL64=run+'/'+name)
    cmd='cd '+run+' && env '+' '.join(k+'='+q(v) for k,v in env.items())
    try:
        p=subprocess.run(adb+['shell',cmd+' timeout -k 5 150 '+q(loader)+' ./dx11_window_probe.exe'],
                         stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,errors='replace')
        dxlogs=device('cat '+run+'/logs/*.log 2>/dev/null || true')
    finally:
        device(cmd+' timeout 10 sh -c '+q('if command -v wineserver >/dev/null; then wineserver -k; fi')+' || true')
    (work/(key+'.log')).write_text(p.stdout+'\n'+dxlogs)
    rows=[]
    for line in p.stdout.splitlines():
        try: row=json.loads(line)
        except ValueError: continue
        if isinstance(row,dict): rows.append(row)
    frames=[x for x in rows if x.get('probe')=='dx11_window']
    samples=[x for x in rows if x.get('probe')=='wine_bridge']
    f=frames[0] if len(frames)==1 else {}
    metrics=all(0<f.get(k,0)<60000 for k in ('frame_ms_p50','frame_ms_p99','frame_ms_avg'))
    logged='DXVK:' in dxlogs or 'DXVK:' in p.stdout
    if not f or f.get('frame_ms_p50',0)>f.get('frame_ms_p99',0): metrics=False
    evidence=(samples and all(x['rss_mb']>0 and x.get('maps_scan_ok') is True and
                              x['aotx_rwxp_count']==0 and x.get('aotx_wx_count')==0 and
                              x.get('total_wx_count')==0 and x['icd']==profile and
                              x['engine']==engine and x['native_dlls'] for x in samples))
    ok=(not p.returncode and metrics and logged and f.get('warmup_discarded')==30 and
        f.get('measured_frames')==300 and f.get('resize_buffers_ok') and f.get('resize_count',0)>0 and
        evidence and (engine!='aotx64' or max(x['aot_hits'] for x in samples)>0))
    return dict(status='PASS' if ok else 'FAIL (exit_or_missing_end_to_end_evidence)',exit_code=p.returncode,
                dxvk_log=logged,metrics=f,samples=samples)

if device('getprop ro.product.model')!='RMX5051': raise SystemExit('Expected RMX5051')
remote=device('mktemp -d /data/local/tmp/aotx_w52c_XXXXXXXX')
if not re.fullmatch('/data/local/tmp/aotx_w52c_[a-zA-Z0-9]{8}',remote): raise SystemExit('Unsafe remote path')
def interrupt(*_): raise KeyboardInterrupt
signal.signal(signal.SIGTERM,interrupt)
runs={}
try:
    for f in (arm/exe, arm/lib, arm/'libaotx_hodll64.so', work/'dx11_window_probe.exe',work/'dx11_window_probe.aot'):
        push(f,remote+'/')
    live=json.loads(device('cd '+remote+' && chmod 700 '+exe+' && LD_LIBRARY_PATH='+remote+' timeout 60 ./'+exe+' --live'))
    save('bridge.json',live)
    print(json.dumps(live),flush=True)
    if not reason:
        for k,f in selected.items():
            item=next(c for c in candidates if c['path']==str(f.relative_to(root)))
            if item['sha256']!=digest(f): raise RuntimeError('staging changed: '+k)
        loader=stage_runtime(selected['wine'])
    for engine in ('aotx64','fex','box64','armor'):
        for profile in ('system','turnip'):
            key=engine+'-'+profile
            if reason: result={'status':reason}
            elif engine!='aotx64' and engine not in selected: result={'status':statuses[engine]}
            elif profile=='turnip' and profile not in selected: result={'status':statuses[profile]}
            else: result=run_external(loader,engine,profile)
            runs[key]=result
            print(key,result['status'],flush=True)
    if any(v['status'].startswith('FAIL') for v in runs.values()): raise SystemExit(1)
finally:
    device('rm -rf '+remote+' && test ! -e '+remote)
    save('wine-runs.json',runs)
    remaining=device('find /data/local/tmp -maxdepth 1 -name "aotx_w52c_*" -print').splitlines()
    save('cleanup.json',{'removed':remote,'remaining':remaining})
    if remaining: raise SystemExit('Other W5-2c directories remain; not removing unowned data')
PY
