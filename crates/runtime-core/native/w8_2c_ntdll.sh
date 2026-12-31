#!/usr/bin/env bash
# Build an isolated W^X ntdll from the same configured Wine objects as the APK.
set -euo pipefail
root=${AOTX_W62_STAGING_DIR:-$HOME/aotx64_staging/w62}
out=$(realpath "$1")
src=$root/src/wine/dlls/ntdll/unix
cp "$src/virtual.c" "$out/"
patch --batch --fuzz=0 -d "$out" -p0 < "$(dirname "$0")/w8_2c_ntdll.patch"
cd "$root/build/wine-bionic"
make -n -W "$src/virtual.c" dlls/ntdll/ntdll.so > "$out/ntdll.recipes"
python3 - "$src" "$out" "$root/out/wine/lib/wine/aarch64-unix/ntdll.so" <<'PY'
import pathlib, re, shlex, subprocess, sys
src, out, baseline = map(pathlib.Path,sys.argv[1:])
objects = {'dlls/ntdll/unix/virtual.o':str(out/'virtual.o'), 'dlls/ntdll/ntdll.so':str(out/'ntdll.new')}
built = []
for recipe in (out/'ntdll.recipes').read_text().replace('\\\n',' ').splitlines():
    cmd = shlex.split(recipe)
    if not cmd or not cmd[0].endswith('clang') or '-o' not in cmd: continue
    obj = cmd[cmd.index('-o')+1]
    if obj not in objects: continue
    if obj.endswith('.o'):
        cmd[cmd.index(str(src/'virtual.c'))] = str(out/'virtual.c')
        cmd += ['-iquote',str(src)]
    subprocess.run([objects.get(arg,arg) for arg in cmd],check=True)
    built.append(obj)
assert built == list(objects)
def needed(path):
    return re.findall(r'NEEDED.*?\[(.*?)\]',subprocess.check_output(['readelf','-Wd',path],text=True))
assert needed(out/'ntdll.new') == needed(baseline)
(out/'ntdll.new').replace(out/'ntdll.so')
PY
