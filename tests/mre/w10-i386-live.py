"""Validate the target PID, not wineboot, on a signed preset launch."""
import pathlib, re, sys
if len(sys.argv) < 2:
    raise SystemExit('usage: w10-i386-live.py <hello or seh log> ...')
for name in sys.argv[1:]:
    text = pathlib.Path(name).read_text(errors='replace')
    pid, exe = re.search(r'Started Wine pid=(\d+) mode=0 target=(hello_x86\.exe|seh_x86\.exe) ', text).groups()
    end = re.search(fr'Wine exited pid={pid} ec=(\d+) ', text)
    assert end and end[1] == '0' and text.index('session_stopped') > end.end(), (pid, exe)
    prefix = f'wine_stderr: aotx_wow64: pid={pid} '
    init = text.index(prefix + 'BTCpuProcessInit')
    # Cold prefix setup also runs an unrelated rundll32. The main thread's
    # Wine TID is the final PE32 ntdll load preceding this native PID's init.
    tid = re.findall(r'(\w+):trace:module:load_wow64_ntdll loaded ', text[:init])[-1]
    assert not re.search(r'failed to load .*syswow64|Fatal signal', text, re.I)
    assert not re.search(fr'{tid}:.*c0000135', text, re.I)
    lines = '\n'.join(l for l in text[init:end.start()].splitlines() if prefix in l)
    assert lines.index('BTCpuSimulate') < lines.index('NtContinue') < lines.index('entry=') < lines.index('NtTerminateProcess')
    assert re.search(r'entry=00401[0-9a-f]{3}', lines)
    assert 'wx=0' in lines and 'slot_flips=0' in lines and not re.search(r'(?:slot_flips|wx)=(?!0\b)',lines)
    for key in ('wow64_sim_enter','wow64_syscall_exit','jit_blocks','s1a_steps'):
        assert re.search(fr'{key}=[1-9]',lines), key
    if exe == 'seh_x86.exe':
        assert 'jit_fault=' in lines and lines.count('NtContinue') >= 2
        fault = re.search(r'jit_fault=(\w+) esp=(\w+)', lines)
        assert f'eip={fault[1]} esp={fault[2]}' in lines
        assert 'rc=c0000005 fault=00000000' in lines
    print(name, pid, 'ec=0 PASS')
