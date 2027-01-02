#!/usr/bin/env python3
"""Check real Android logcat captures: zero exit alone can hide a lost stderr tail."""
import argparse
import re
from pathlib import Path

parser = argparse.ArgumentParser()
parser.add_argument('preset', choices=['hello_x86', 'seh_x86', 'compat_probe_x86', 'compat_probe_x64', 'mafia2'])
parser.add_argument('log', type=Path)
args = parser.parse_args()
text = args.log.read_text(errors='replace')


def require(pattern):
    m = re.search(pattern, text, re.I)
    if not m:
        raise SystemExit('Missing live marker: ' + pattern)
    return m.group(0)


require(re.escape(args.preset + '.exe'))
if args.preset == 'mafia2':
    for dll in ('XINPUT1_3', 'd3d9', 'd3dx9_42', 'WTSAPI32'):
        require(r'Loaded [^\n]*\\' + dll + r'\.dll" at [0-9a-f]+: builtin')
    for dll in ('binkw32', 'common', 'APEX_release', 'PhysXLoader'):
        require(dll + r'\.dll",PROCESS_ATTACH,')
    if re.search(r'err:module:import_dll|loader_init[^\n]*c0000135', text, re.I):
        raise SystemExit('Loader failed')
    print(require(r'aotx_wow64: pid=\d+ entry=[0-9a-f]{8}'))
else:
    require(r'Wine exited pid=\d+ ec=0\b')
    if args.preset.startswith('compat_'):
        stages = 'COM XInput WTSAPI32 MFStartup XAudio2Create FAudio WMI compiler D3DX9 D3D9'
        if args.preset.endswith('x64'):
            stages += ' ISA DXGI D3D10Core D3D11 VC140'
        for stage in stages.split():
            require(r'W11 ok ' + stage + r'\b')
        require(r'W11 PASS\b')
print('PASS', args.preset)
