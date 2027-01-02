"""Verify W11's signed dev APK against the inputs the non-dev packager checks."""
import argparse
import hashlib
import io
from pathlib import Path
import zipfile

parser = argparse.ArgumentParser()
parser.add_argument('apk', type=Path)
parser.add_argument('stage', type=Path, help='local w11_compat directory')
args = parser.parse_args()
root = Path(__file__).resolve().parents[2]
native = root/'crates/runtime-core/native'
with zipfile.ZipFile(args.apk) as apk, zipfile.ZipFile(io.BytesIO(apk.read('assets/wine_runtime.zip'))) as wine:
    backend = wine.read('w11-backend').decode().strip()
    assert backend in ('dxvk', 'wined3d')
    for row in (native/'w11_dxvk.sha256').read_text().splitlines():
        expected, rel = row.split()
        arch, name = rel.split('/')
        raw = (args.stage/rel).read_bytes()
        assert hashlib.sha256(raw).hexdigest() == expected, rel
        if arch == 'arm':
            assert 'wine/lib/wine/aarch64-windows/'+name not in wine.namelist()
            path = 'dxvk/'+name
        else:
            path = 'wine/x86/lib/wine/i386-windows/'+name
            if backend == 'wined3d' and name == 'd3d9.dll':
                assert wine.read(path) != (args.stage/'builtin'/rel).read_bytes()
                continue
        data = wine.read(path)
        assert data[:64] == raw[:64] and data[96:] == raw[96:], rel
        assert data[64:96] == b'Wine builtin DLL'.ljust(32,b'\0'), rel
        assert data == (args.stage/'builtin'/rel).read_bytes(), rel
    print('Matched both DXVK sets, x86 d3d9:', backend)
