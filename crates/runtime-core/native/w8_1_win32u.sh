#!/usr/bin/env bash
# Reuse W6-2's configured compiler, objects and link line, not its install tree.
set -euo pipefail
native=$(cd "$(dirname "$0")" && pwd)
root=${AOTX_W62_STAGING_DIR:-$HOME/aotx64_staging/w62}
src=$root/src/wine/dlls/win32u out=$root/build/w81
mkdir -p "$out"
cp "$src"/{dce,driver,sysparams,vulkan,rawinput}.c "$native/w8_1_win32u.h" "$out/"
patch --batch --fuzz=0 -d "$out" -p0 < "$native/w8_1_win32u.patch"
cd "$root/build/wine-bionic"
make -n -o dlls/ntdll/ntdll.so -W "$src/sysparams.c" -W "$src/dce.c" -W "$src/driver.c" -W "$src/vulkan.c" -W "$src/rawinput.c" dlls/win32u/win32u.so > "$out/recipes"
LC_ALL=C python3 - "$src" "$out" "$root/out/wine/lib/wine/aarch64-unix/win32u.so" <<'PY'
import pathlib, re, shlex, subprocess, sys
src, out, baseline = map(pathlib.Path,sys.argv[1:])
objects = {'dlls/win32u/'+s:str(out/s) for s in ('driver.o','dce.o','sysparams.o','vulkan.o','rawinput.o','win32u.so')}
built = set()
for recipe in (out/'recipes').read_text().replace('\\\n',' ').splitlines():
    cmd = shlex.split(recipe)
    if not cmd or not cmd[0].endswith('clang') or '-o' not in cmd: continue
    obj = cmd[cmd.index('-o')+1]
    if obj not in objects: continue
    if obj.endswith('.o'):
        name = pathlib.Path(obj).with_suffix('.c').name
        assert '-ffixed-x18' in cmd
        cmd[cmd.index(str(src/name))] = str(out/name)
    else: assert len(built)==5
    subprocess.run([objects.get(arg,arg) for arg in cmd],check=True)
    built.add(obj)
assert built==objects.keys()
def inspect(path):
    return subprocess.check_output(['readelf','-Wld',path],text=True)
elf=inspect(out/'win32u.so')
needed=lambda s:re.findall(r'NEEDED.*?\[(.*?)\]',s)
assert needed(elf)==needed(inspect(baseline)) and 'libaotx_surface_bridge.so' not in needed(elf)
assert all(l.endswith('0x4000') for l in elf.splitlines() if l.strip().startswith('LOAD '))
assert re.search(r'GNU_STACK.* RW ',elf)
assert '__emutls_get_address' not in subprocess.check_output(['readelf','-Wr',out/'win32u.so'],text=True)
print('win32u: unchanged Wine dependencies',needed(elf))
PY
