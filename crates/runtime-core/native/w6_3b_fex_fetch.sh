#!/usr/bin/env bash
# Only unittests/ASM. No workspace checkout, submodules or persistent remote.
set -euo pipefail
repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd -P)
stage=$(realpath -m -- "${AOTX_W63_STAGING_DIR:-$HOME/aotx64_staging/w63}")
case "$stage/" in "$repo/"*|//) echo 'FEX staging must be external' >&2; exit 2;; esac
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_OBJECT_DIRECTORY GIT_ALTERNATE_OBJECT_DIRECTORIES
export GIT_TERMINAL_PROMPT=0 LC_ALL=C
url=https://github.com/FEX-Emu/FEX.git
sha=8e471a8be34f38c0a585257e6177caeb2f67a980
mkdir -p -- "$stage"
cd "$stage"
if git rev-parse --git-dir &>/dev/null || [[ -L fex-asm || -L fex-asm/.git ]]; then exit 2; fi
if [[ ! -e fex-asm ]]; then
    tmp=$(mktemp -d .fex.XXXXXXXX)
    trap 'rm -rf -- "$tmp"' EXIT
    git init -q "$tmp"
    git -C "$tmp" sparse-checkout set --no-cone '/unittests/ASM/'
    g=(git -C "$tmp" -c remote.fex.url="$url" -c remote.fex.promisor=true)
    "${g[@]}" fetch --no-tags --no-recurse-submodules --depth=1 --filter=blob:none fex "$sha"
    "${g[@]}" -c remote.fex.partialclonefilter=blob:none checkout -q --detach "$sha"
    git -C "$tmp" config --local --remove-section remote.fex || :
    mv -T -- "$tmp" fex-asm
    trap - EXIT
fi
[[ -d fex-asm/.git && $(git -C fex-asm rev-parse HEAD) == "$sha" ]]
# Verify bytes against the pinned tree before generating or accepting a manifest.
python3 - "$sha" "$url" <<'PY'
import sys, subprocess, hashlib, json
from pathlib import Path
sha,url=sys.argv[1:]
root=Path('fex-asm')
tree = subprocess.check_output(['git','-C',root,'ls-tree','-r','-z',sha,'unittests/ASM'])
expected={}
for line in tree.rstrip(b'\0').split(b'\0'):
    info,name=line.split(b'\t',1)
    expected[root/name.decode()]=info.split()[2].decode()
files=sorted(p for p in (root/'unittests/ASM').rglob('*') if p.is_file())
if not files or set(files)!=expected.keys(): raise SystemExit('unexpected sparse tree')
sums=[]
for p in files:
    if p.resolve()!=p.absolute(): raise SystemExit('symlink in staging')
    b=p.read_bytes()
    if hashlib.sha1(b'blob %d\0'%len(b)+b).hexdigest()!=expected[p]: raise SystemExit(f'changed file: {p}')
    sums.append(f'{hashlib.sha256(b).hexdigest()}  {p}\n')
sums=''.join(sums).encode()
manifest=dict(repo=url,commit=sha,sparse_path='unittests/ASM',files=len(files),
              asm_files=sum(p.suffix=='.asm' for p in files),sha256sums_sha256=hashlib.sha256(sums).hexdigest())
for path,data in [('SHA256SUMS',sums),('MANIFEST.json',(json.dumps(manifest,indent=2)+'\n').encode())]:
    p=Path(path)
    if p.is_symlink(): raise SystemExit('unsafe manifest')
    if not p.exists(): p.open('xb').write(data)
    elif p.read_bytes()!=data: raise SystemExit(f'{p} mismatch, preserving existing checkout')
print(json.dumps(manifest))
PY
sha256sum --quiet -c SHA256SUMS
