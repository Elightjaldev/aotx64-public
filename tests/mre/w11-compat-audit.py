"""Check real packaged PE imports (including delay, ordinal, EC view and forwarders)."""
import argparse
import concurrent.futures
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import tempfile
import zipfile

import pefile

TOOLS = Path(os.environ.get('AOTX_LLVM_MINGW_BIN', Path.home()/'aotx64_staging/w62/toolchain/llvm-mingw/bin'))


def apisets(image):
    p = pefile.PE(data=image, fast_load=True)
    data = next(s.get_data() for s in p.sections if s.Name.startswith(b'.apiset'))
    def text(off, size):
        return data[off:off+size].decode('utf-16le').lower()
    v, _, _, count, offset = struct.unpack_from('<5I', data)
    assert v == 6
    table = {}
    for i in range(count):
        _, off, _, length, values, n = struct.unpack_from('<6I', data, offset + 24*i)
        dest = table[text(off, length)] = {}
        for j in range(n):
            _, a, b, c, d = struct.unpack_from('<5I', data, values + 20*j)
            dest[text(a, b)] = text(c, d)
    return table


def parse(path):
    # LLVM rejects a valid, empty ordinal table (Unix-only drivers).
    image = pefile.PE(str(path), fast_load=True)
    directory = image.OPTIONAL_HEADER.DATA_DIRECTORY[0]
    exports_flag = ["--coff-exports"] if directory.Size else []
    if directory.Size and not image.get_dword_at_rva(directory.VirtualAddress+36):
        count, start = (image.get_dword_at_rva(directory.VirtualAddress+i) for i in (20, 28))
        if count and not any(image.get_data(start, 4*count)):
            exports_flag = []
    image.close()
    out = subprocess.check_output([TOOLS/'llvm-readobj', '--coff-imports', *exports_flag, path], text=True)
    views = []
    for view in out.split('HybridObject {'):
        fmt = re.search(r'Format: COFF-(\S+)', view)[1]
        imports, exports = [], {}
        for m in re.finditer(r'^( *)(DelayImport|Import|Export) \{\n\s*(Name|Ordinal): (.*?)\n(.*?)^\1\}', view, re.M | re.S):
            _, kind, _, name, body = m.groups()
            if kind == 'Export':
                fwd = re.search(r'ForwardedTo: (\S+)', body)
                if not fwd and not int(re.search(r'RVA: (\S+)', body)[1], 0):
                    continue
                exports[int(name)] = to = fwd[1] if fwd else None
                sym = re.search(r'Name: (\S+)', body)
                if sym:
                    exports[sym[1]] = to
            else:
                for sym, num in re.findall(r'Symbol: (.*?) \((\d+)\)', body):
                    imports.append((kind, name.lower(), sym or int(num)))
        assert len(imports) == view.count('Symbol: '), path
        views.append((fmt, imports, exports))
    return views


def check(images, api, roots):
    checked = {'Import': 0, 'DelayImport': 0}
    errors = []
    pending = list(roots)
    done = set()
    def resolve(src, name, key, view, seen):
        alias = api.get(name.rsplit('-', 1)[0], {}) if name.startswith(('api-', 'ext-')) else {}
        name = alias.get(src, alias.get('', name))
        if name not in images or (name, key) in seen:
            return False
        pending.append(name)
        variants = images[name]
        table = variants[min(view, len(variants)-1)][2]
        if key not in table:
            return False
        if not table[key]:
            return True
        dll, sym = table[key].rsplit('.', 1)
        return resolve(name, dll.lower()+'.dll', int(sym[1:]) if sym.startswith('#') else sym,
                       view, seen | {(name, key)})
    while pending:
        name = pending.pop()
        if name in done:
            continue
        done.add(name)
        for view, (fmt, imports, _) in enumerate(images[name]):
            for kind, dll, sym in imports:
                checked[kind] += 1
                if not resolve(name, dll, sym, view, set()):
                    errors.append(f'{kind} {fmt} {name}:{dll}!{sym}')
    return dict(images=len(done), checked=checked, unresolved=errors)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('runtime', type=Path)
    parser.add_argument('--game', type=Path)
    parser.add_argument('--json', type=Path)
    args = parser.parse_args()
    report = {}
    with zipfile.ZipFile(args.runtime) as z, tempfile.TemporaryDirectory() as tmp:
        api = apisets(z.read('wine/lib/wine/aarch64-windows/apisetschema.dll'))
        for arch in ('aarch64', 'i386'):
            files = {}
            for n in z.namelist():
                if '/'+arch+'-windows/' not in n and not (arch == 'aarch64' and n.startswith('dxvk/')):
                    continue
                name = Path(n).name.lower()
                assert name not in files, name
                path = Path(tmp)/name
                path.write_bytes(z.read(n))
                files[name] = path
            with concurrent.futures.ThreadPoolExecutor(5) as pool:
                images = dict(zip(files, pool.map(parse, files.values())))
            assert images and 'ntdll.dll' in images
            for name, views in images.items():
                assert (views[0][0] == 'i386') == (arch == 'i386'), (name, views[0][0])
            report[arch] = check(images, api, images)
            if arch == 'i386' and args.game:
                local = {p.name.lower(): p for p in args.game.iterdir() if p.suffix.lower() in ('.dll', '.exe')}
                required = 'mafia2.exe binkw32.dll common.dll apex_release.dll physxloader.dll'.split()
                assert set(required) <= local.keys()
                for name, path in local.items():
                    images[name] = parse(path)
                report['mafia2'] = check(images, api, required)
    if args.json:
        args.json.write_text(json.dumps(report, indent=2)+'\n')
    for key, row in report.items():
        print(key, row['images'], row['checked'], 'unresolved:', len(row['unresolved']), row['unresolved'][:3])
    return any(row['unresolved'] for row in report.values())


if __name__ == '__main__':
    raise SystemExit(main())
