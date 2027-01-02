"""Build only W9 modules, using configured Wine's exact target and import libs."""
from pathlib import Path
import os, shlex, subprocess, sys
native = Path(__file__).resolve().parent
root, out = (Path(arg).resolve() for arg in sys.argv[1:])
src = root/'src/wine/dlls'
out.mkdir(exist_ok=True, parents=True)
os.chdir(root/'build/wine-bionic')
os.environ['PATH'] = str(root/'toolchain/llvm-mingw/bin')+':'+os.environ['PATH']

def recipes(source, target):
    lines = subprocess.check_output(['make','-n','-o','dlls/ntdll/ntdll.so','-W',source,target],text=True)
    for line in lines.replace('\\\n',' ').splitlines():
        cmd = shlex.split(line)
        if '-o' in cmd and cmd[0].endswith(('clang','winegcc')):
            yield cmd[cmd.index('-o')+1], cmd

def unix(name, source):
    base='dlls/winebus.sys/'
    orig=src/'winebus.sys/unixlib.c'
    for obj,cmd in recipes(orig,base+'winebus.so'):
        if obj==base+'unixlib.o':
            assert '-ffixed-x18' in cmd
            cmd[cmd.index(str(orig))]=native/source
            cmd[cmd.index(obj)]=out/(name+'.o')
            cmd+=['-I'+str(out),'-I'+str(src/'mmdevapi'),'-Wno-declaration-after-statement']
        elif obj==base+'winebus.so':
            cmd=[x for x in cmd if not (x.startswith(base) and x.endswith('.o'))]
            cmd[cmd.index(obj)]=out/(name+'.so')
            cmd[cmd.index('-Wl,-soname,winebus.so')]='-Wl,-soname,'+name+'.so'
            cmd += [out/(name+'.o'), '-ldl','-lm']
        else: continue
        subprocess.run(cmd,check=True)
    assert (out/(name+'.so')).is_file()

def clients(src, out, architectures):
    out.mkdir(exist_ok=True, parents=True)
    base='dlls/xinput1_3/'
    orig=src/'xinput1_3/main.c'
    target=base+architectures[0]+'-windows/xinput1_3.dll'
    objs={base+a+'-windows/main.o':out/(a+'.o') for a in architectures}
    for obj,cmd in recipes(orig,target):
        if obj in objs:
            cmd[cmd.index(str(orig))]=native/'w9_xinput.c'
            subprocess.run([objs.get(x,x) for x in cmd]+([] if architectures[0]=='i386' else ['-ffixed-x18']),check=True)
        if obj!=target: continue
        for name in ('xinput1_3','xinput1_4','xinput9_1_0','winepulse'):
            drv=name=='winepulse'
            spec=out/'winepulse.spec' if drv else src/name/(name+'.spec')
            if drv: spec.write_text('# Unix-only MMDevAPI driver\n')
            repl={**objs,target:out/(name+('.drv' if drv else '.dll')),str(orig.with_name('xinput1_3.spec')):spec}
            link=[repl.get(x,x) for x in cmd if not x.endswith('version.res') and not (drv and x in objs)]
            subprocess.run(link,check=True)
    # The PE linker derives a .dll export name even for .drv. Wine's
    # builtin lookup uses that name for the paired Unix library.
    drv=out/'winepulse.drv'
    data=drv.read_bytes()
    assert b'winepulse.dll\0' in data or b'winepulse.drv\0' in data
    drv.write_bytes(data.replace(b'winepulse.dll\0',b'winepulse.drv\0'))

# Reuse the exact pinned Wine parameter converters, not a second hand-written
# copy of MMDevAPI layouts. No PulseAudio implementation or headers linked.
pulse=(src/'winepulse.drv/pulse.c').read_text()
thunks=pulse[pulse.index('typedef UINT PTR32;'):pulse.index('const unixlib_entry_t __wine_unix_call_wow64_funcs')]
for api, impl in zip(('main_loop get_endpoint_ids create_stream release_stream get_render_buffer '
                       'get_capture_buffer is_format_supported get_loopback_capture_device get_mix_format '
                       'get_device_period get_buffer_size get_latency get_current_padding get_next_packet_size '
                       'get_frequency get_position set_volumes set_event_handle test_connect get_prop_value').split(),
                      ('loop devices create_guest destroy buffer no_get_capture_buffer supported '
                       'no_get_loopback_capture_device mix_format periods size_query latency padding '
                       'no_get_next_packet_size frequency position volume event probe prop').split(),strict=True):
    assert 'pulse_'+api+'(' in thunks
    thunks=thunks.replace('pulse_'+api+'(',impl+'(')
(out/'w10_mmdev_thunks.h').write_text(thunks)
clients(src,out,('aarch64','arm64ec'))
unix('xinput1_3','w9_pad_unix.c')
unix('winepulse','w9_mmdev.c')

if os.environ.get('AOTX_BUILD_W82B'):
    stage=Path(os.environ.get('AOTX_W10_I386_DIR',root.parent/'w10_i386'))
    os.chdir(stage/'build')
    subprocess.run(['make','-s','dlls/xinput1_3/i386-windows/xinput1_3.dll'],check=True)
    clients(stage/'src/dlls',out/'i386',('i386',))
