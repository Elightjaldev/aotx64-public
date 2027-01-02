"""Check an actual APK and (optionally) the matching RMX5051 Wine launch log."""
import hashlib, io, json, pathlib, re, struct, subprocess, sys, tempfile, zipfile

v = pathlib.Path('target/w9/w103')
m = json.loads((v/'i386_manifest.json').read_text())
with zipfile.ZipFile(sys.argv[1]) as apk:
    wine = zipfile.ZipFile(io.BytesIO(apk.read('assets/wine_runtime.zip')))
    files = {f.split('/')[-1] for f in wine.namelist() if '/i386-windows/' in f}
    assert files and files == {f['name'] for f in m['files']}, 'wrong i386-windows payload'
    for row in m['files']:
        data = wine.read('wine/x86/lib/wine/i386-windows/' + row['name'])
        assert len(data) == row['size'] and hashlib.sha256(data).hexdigest() == row['sha256']
        assert set(row['imports'] + row['delay'] + row['forward']) <= files
    for name, sha in m['arm64'].items():
        assert hashlib.sha256(wine.read('wine/lib/wine/aarch64-windows/' + name)).hexdigest() == sha
    assert wine.read('wine/lib/wine/aarch64-windows/aotx_wow64cpu.dll') == pathlib.Path('target/w9/w10/aotx_wow64cpu.dll').read_bytes()
    assert apk.read('assets/preset/hello_x86.exe') == pathlib.Path('target/w9/w10/hello_x86.exe').read_bytes()
    assert apk.read('assets/preset/seh_x86.exe') == pathlib.Path('target/w9/w10/seh_x86.exe').read_bytes()
    assert apk.read('assets/preset/x87_probe.exe') == pathlib.Path('target/w9/w10/x87_probe.exe').read_bytes()
    nt = wine.read('wine/x86/lib/wine/i386-windows/ntdll.dll')
    with tempfile.NamedTemporaryFile() as tmp:
        tmp.write(nt); tmp.flush()
        exp = subprocess.check_output(['llvm-readobj', '--coff-exports', tmp.name], text=True)
    rva = int(re.search(r'Name: LdrInitializeThunk\s+RVA: (0x\w+)', exp)[1], 16)
    pe, = struct.unpack_from('<I', nt, 60)
    table = pe+24+struct.unpack_from('<H', nt, pe+20)[0]
    for i in range(struct.unpack_from('<H', nt, pe+6)[0]):
        addr, size, offset = struct.unpack_from('<III', nt, table+40*i+12)
        if addr <= rva <= addr+size-16:
            first = nt[offset+rva-addr:offset+rva-addr+16].hex()
            break
    else:
        raise ValueError('LdrInitializeThunk outside ntdll sections')
print(f'PE32={len(files)} LdrInitializeThunk={rva:#x} bytes={first}')

# First wineboot can start an additional PE32 rundll32. Never accept its
# BTCpuSimulate as evidence for the requested image.
for raw in sys.argv[2:]:
    log = pathlib.Path(raw).read_text(errors='replace')
    pid, exe = re.search(r'Started Wine pid=(\d+) mode=0 target=(hello_x86\.exe|seh_x86\.exe|x87_probe\.exe|mafia2\.exe) ', log).groups()
    assert 'prefix_x86 ' in log and not re.search(r'failed to load .*syswow64|Fatal signal', log, re.I)
    prefix = f'wine_stderr: aotx_wow64: pid={pid} '
    init, thread, sim = [log.index(prefix+event) for event in ('BTCpuProcessInit', 'BTCpuThreadInit', 'BTCpuSimulate')]
    end = log.index(f'Wine exited pid={pid} ec=')
    assert init < thread < sim < end < log.index('session_stopped')
    if exe != 'mafia2.exe':
        assert log.startswith(f'Wine exited pid={pid} ec=0 ', end)
        assert sim < log.index(prefix+'NtContinue') < log.index(prefix+'entry=') < log.index(prefix+'NtTerminateProcess') < end
    params = dict(re.findall(r'(\w+)=(\S+)', log[sim:].splitlines()[0]))
    assert params['wow64_init'] == params['wow64_sim_enter'] == '1'
    assert params['code'] == first and params['rc'] == '00000000'
    samples = [line for line in log.splitlines() if prefix in line and 'jit_blocks=' in line]
    assert samples and all(' wx=0' in line and ' slot_flips=0 ' in line for line in samples)
    assert all(0 < int(params[f],16) < 2**32 for f in ('eip', 'esp', 'teb32'))
    assert 'teb32='+params['teb32'] in log[thread:].splitlines()[0]
    loads = list(re.finditer(r'(\w+):trace:module:load_wow64_ntdll loaded .*syswow64\\\\ntdll.dll" at (0x\w+)', log[:init]))
    tid, base = loads[-1].groups()
    if exe != 'mafia2.exe':
        assert not re.search(fr'{tid}:.*c0000135', log, re.I)
    assert int(params['eip'],16) == int(base,16) + rva
    for name in ('wow64.dll', 'wow64win.dll', 'aotx_wow64cpu.dll'):
        assert any(tid+':trace:loaddll:build_module Loaded' in line and '\\'+name+'" at ' in line
                   for line in log[loads[-1].end():sim].splitlines()), name
    va = re.findall(r'W10\.va .*', log)
    assert va and all((int(p,16)&0x00ffffffffffffff) > 2**32 for line in va for p in re.findall(r'0x[0-9a-f]+', line))
    print(exe, json.dumps(params))
