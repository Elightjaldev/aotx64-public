"""Check every named and ordinal PE32 import, following forwarded exports."""
import argparse
import hashlib
import json
from pathlib import Path
import pefile

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('manifest', type=Path)
parser.add_argument('staged', type=Path)
parser.add_argument('--game', type=Path)
args = parser.parse_args()
images = {}
exports = {}


def add(path, sha=None, module=None):
    name = module or path.name.lower()
    data = path.read_bytes()
    assert not sha or hashlib.sha256(data).hexdigest() == sha, name
    pe = pefile.PE(data=data, fast_load=True)
    assert (pe.FILE_HEADER.Machine, pe.OPTIONAL_HEADER.Magic) == (332, 267)
    pe.parse_data_directories(directories=[0, 1, 13])
    images[name] = pe
    exports[name] = table = {}
    for sym in getattr(getattr(pe, 'DIRECTORY_ENTRY_EXPORT', None), 'symbols', []):
        if sym.address:
            table[sym.ordinal] = sym.forwarder
            if sym.name:
                table[sym.name] = sym.forwarder


def resolve(dll, symbol, seen=()):
    if dll.startswith("api-ms-win-crt-"):
        dll = "ucrtbase.dll"
    key = dll, symbol
    if key in seen or symbol not in exports.get(dll, {}):
        return False
    target = exports[dll][symbol]
    if not target:
        return True
    mod, sym = target.rsplit(b'.', 1)
    return resolve(mod.decode().lower()+'.dll', int(sym[1:]) if sym.startswith(b'#') else sym, seen+(key,))


for row in json.loads(args.manifest.read_text())['files']:
    add(Path(row.get('source', args.staged/row['name'])), row['sha256'], row['name'])
if args.game:
    local = {f.name.lower(): f for f in args.game.iterdir()}
    for name in ('mafia2.exe', 'binkw32.dll', 'common.dll', 'apex_release.dll', 'physxloader.dll'):
        add(local[name])

missing = []
for kind in ('IMPORT', 'DELAY_IMPORT'):
    count = 0
    errors = []
    for src, pe in images.items():
        for dep in getattr(pe, 'DIRECTORY_ENTRY_'+kind, ()):
            dll = dep.dll.decode().lower()
            for i in dep.imports:
                count += 1
                if not resolve(dll, i.name or i.ordinal):
                    errors.append(f'{src}:{dll}!{i.name.decode() if i.name else i.ordinal}')
    print(kind, len(images), 'images', count, 'symbols, unresolved:', len(errors))
    print(*errors, sep='\n')
    missing.extend(errors)
raise SystemExit(bool(missing))
