"""Verify W62-compatible i386 builds. No host Wine or system DLL fallback."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import struct
import subprocess as sp
import tempfile

REV = 'c5be294eb42e7c97641c56e7f7f9b87a7c49d314'
TAG = 'proton-11.0-3-20261226'
ROOTS = set('''ntdll.dll kernel32.dll kernelbase.dll user32.dll gdi32.dll win32u.dll
    advapi32.dll sechost.dll rpcrt4.dll ucrtbase.dll msvcrt.dll ole32.dll combase.dll
    winmm.dll dinput8.dll rundll32.exe wtsapi32.dll d3dx9_42.dll d3dcompiler_43.dll winevulkan.dll
    vulkan-1.dll mmdevapi.dll dsound.dll d3d9.dll xinput1_3.dll'''.split())
DLLDIR = 'lib/wine/i386-windows'


HERE = Path(__file__).parent
LAYERS = [{x if '.' in x else x+'.dll' for x in line.split()}
          for line in (HERE/'w11_layers.txt').read_text().splitlines()]
COMPAT = set.union(*LAYERS[:4])
DXVK = LAYERS[5]


def graphics(stage):
    root = Path(os.environ.get('AOTX_W11_DIR', stage.parent/'w11_compat'))
    for row in (HERE/'w11_dxvk.sha256').read_text().splitlines():
        sha, file = row.split()
        data = (root/file).read_bytes()
        require(digest(data) == sha, f'wrong DXVK {file}')
        # Wine 11 virtual_map_builtin_module ignores vanilla MinGW DOS stubs.
        # Brand only our ten pinned builds, never a user's PE or a signed DLL.
        require(data[:2]==b'MZ' and struct.unpack_from('<I',data,60)[0]>=96, 'no DOS stub')
        builtin = data[:64] + b'Wine builtin DLL'.ljust(32, b'\0') + data[96:]
        dest = root/'builtin'/file
        dest.parent.mkdir(parents=True,exist_ok=True)
        if not dest.exists() or dest.read_bytes()!=builtin:
            with tempfile.NamedTemporaryFile(dir=dest.parent, delete=False) as tmp:
                tmp.write(builtin)
            os.replace(tmp.name,dest)
    return root/'builtin'


def require(ok, message):
    if not ok:
        raise SystemExit('W10 i386: ' + message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def inspect(path, tools):
    def host(name):
        return "ucrtbase.dll" if name.startswith("api-ms-win-crt-") else name
    data = path.read_bytes()
    off, = struct.unpack_from('<I', data, 60)
    require(data[:2] == b'MZ' and off >= 64 and data[off:off+6] == b'PE\0\0L\x01'
            and data[off+24:off+26] == b'\x0b\x01', f'not PE32/i386: {path}')
    imports = sp.check_output([tools/'llvm-readobj', '--coff-imports', path], text=True)
    deps = {'imports': set(), 'delay': set(), 'forward': set()}
    records = re.findall(r'^(Delay)?Import \{\n  Name: (\S+)', imports, re.M)
    for kind, name in records:
        deps['delay' if kind else 'imports'].add(host(name.lower()))
    require(len(records) == len(re.findall(r'^(?:Delay)?Import \{', imports, re.M)),
            f'incomplete import parse: {path}')
    exports = sp.check_output([tools/'llvm-objdump', '-p', path], text=True)
    for module in re.findall(r'\(forwarded to (.+?)\.[^.\s]+\)', exports):
        # Private legacy Win16 entry points, not PE32 imports (--disable-win16).
        if module.lower() != 'krnl386.exe16':
            deps['forward'].add(module.lower() + '.dll')
    return dict(name=path.name, size=len(data), sha256=digest(data), machine='0x014c', magic='0x010b',
                **{k: sorted(v) for k, v in deps.items()})


def build_new(stage, root, tools):
    """Use only the patched W62 checkout, sysroot and host tools, never make install."""
    base, build = stage/'src/wine', root/'build'
    require(not root.is_relative_to(stage) and not root.is_relative_to(Path.cwd()),
            'use a new directory outside W62 and the repo')
    require(sp.check_output(['git', '-C', base, 'rev-parse', 'HEAD'], text=True).strip() == REV,
            'wrong source revision')
    cfg = (stage/'build/wine-bionic/config.log').read_text()
    opts = shlex.split(next(s for s in cfg.splitlines() if '/configure --build=' in s))[2:]
    opts[opts.index('--enable-archs=arm64ec,aarch64')] += ',i386'
    prefix = root/'out/wine'
    idx = opts.index('--prefix='+str(stage/'out/wine'))
    opts[idx:idx+1] = [f'--prefix={prefix}', f'--exec-prefix={prefix}',
                       f'--bindir={prefix}/bin', f'--libdir={prefix}/lib']
    env = os.environ.copy()
    for key in ('CC','CFLAGS','CXX','CXXFLAGS','CPPFLAGS','FREETYPE_CFLAGS','FREETYPE_LIBS','LDFLAGS'):
        val = re.search(r'^ac_cv_env_'+key+r'_value=(.*)$', cfg, re.M)[1]
        env[key], = shlex.split(val)
    ndk = Path(env['CC']).parent
    strip = ndk/'llvm-strip'
    env.update(PATH=f"{tools}:{ndk}:{env['PATH']}", AS=env['CC'], CROSSCFLAGS='-O2 -g0',
               AR=str(ndk/'llvm-ar'), RANLIB=str(ndk/'llvm-ranlib'), LD=str(ndk/'ld.lld'),
               STRIP=str(strip), DLLTOOL=str(tools/'llvm-dlltool'), ac_cv_lib_soname_vulkan='libvulkan.so',
               PKG_CONFIG_LIBDIR=str(stage/'out/sysroot/lib/pkgconfig'))
    root.mkdir()  # Never overwrite an existing stage, even a failed one.
    build.mkdir()
    (prefix/DLLDIR).mkdir(parents=True)
    sp.run(['cp', '-a', '--reflink=auto', base, root/'src'], check=True)
    sp.run([root/'src/configure', *opts], cwd=build, env=env, check=True)
    makefile = (build/'Makefile').read_text()
    targets = {name: target for target, name in re.findall(
        r'^((?:dlls|programs)/[-_a-zA-Z0-9.]+/i386-windows/([-_a-zA-Z0-9.]+)):', makefile, re.M)}
    pending, done = set(ROOTS), set()
    while pending:
        names = sorted(pending)
        require(pending <= targets.keys(), f'missing PE build targets: {pending-targets.keys()}')
        sp.run(['make', '-s', '-j'+os.environ.get('JOBS', '9'), *(targets[n] for n in names)],
               cwd=build, env=env, check=True)
        done.update(names)
        pending.clear()
        for name in names:
            path = prefix/DLLDIR/name
            sp.run([strip, '--strip-all', build/targets[name], '-o', path], check=True)
            row = inspect(path, tools)
            pending.update(set(row['imports'] + row['delay'] + row['forward']) - done)


def verify(stage, *, build=False, out=Path('target/w9/w103/i386_manifest.json')):
    root = Path(os.environ.get('AOTX_W10_I386_DIR', stage.parent/'w10_i386')).resolve()
    src, base = root/'src', stage/'src/wine'
    tools = Path(os.environ.get('AOTX_LLVM_MINGW_BIN', stage/'toolchain/llvm-mingw/bin'))
    if build:
        build_new(stage, root, tools)
    require((root/'build/config.log').is_file(), 'missing stage: run python3 crates/runtime-core/native/w10_i386.py --build')
    win = stage/'out/wine/lib/wine/aarch64-windows'
    def git(tree, *args):
        return sp.check_output(['git', '-C', tree, *args])
    for tree in (base, src):
        require(git(tree, 'rev-parse', 'HEAD', TAG+'^{commit}').decode().splitlines() == [REV, REV],
                f'wrong revision: {tree}')
    patch = git(src, 'diff', '--binary', 'HEAD')
    require(patch == git(base, 'diff', '--binary', 'HEAD'), 'W62 patches differ')
    syscalls = {}
    for name in ('ntdll/ntsyscalls.h', 'win32u/win32syscalls.h', 'ntdll/ntdll.spec', 'win32u/win32u.spec'):
        data = (src/'dlls'/name).read_bytes()
        require(data and data == (base/'dlls'/name).read_bytes(), f'syscall mismatch: {name}')
        syscalls[name] = digest(data)
    config = next(s.strip() for s in (root/'build/config.log').read_text().splitlines() if '/configure --build=' in s)
    require(str(src/'configure') in config and '--enable-archs=arm64ec,aarch64,i386' in config,
            'wrong PE configuration')
    files = root/'out/wine'/DLLDIR
    backend = os.environ.get('AOTX_W10_D3D9', 'dxvk')
    require(backend in ('dxvk','wined3d'), 'bad D3D9 selection')
    dxvk = graphics(stage)
    overrides = {name: dxvk/'i386'/name for name in DXVK if backend=='dxvk' or name!='d3d9.dll'}
    overrides.update({name: Path('target/w82b/w9/i386')/name for name in LAYERS[4]})
    overrides['winegstreamer.dll'] = root/'w11-media/i386.dll'
    # Wine vcruntime140_1.spec exports __CxxFrameHandler4 on x64 only.
    pending, rows = (ROOTS | COMPAT | DXVK | LAYERS[4]) - {"vcruntime140_1.dll"}, {}
    roots = sorted(pending)
    strip = Path(next(s.split(' = ', 1)[1] for s in (root/'build/Makefile').read_text().splitlines()
                      if s.startswith('STRIP = ')))
    require(strip.name == 'llvm-strip' and strip.is_absolute(), 'expected NDK llvm-strip')
    with tempfile.TemporaryDirectory() as tmp:
        while pending:
            name = min(pending)
            pending.remove(name)
            require(re.fullmatch(r'[a-z0-9_-]+\.(dll|exe|drv)', name), f'invalid name {name}')
            if name in overrides:
                path = overrides[name]
                row = dict(inspect(path, tools), name=name, source=str(path))
                rows[name] = row
                pending.update(set(row['imports'] + row['delay'] + row['forward']) - rows.keys())
                continue
            path = files/name
            require(path.is_file() and not path.is_symlink(), f'missing staged {path}')
            row = inspect(path, tools)
            # Never accept a similarly named system DLL in the staging output.
            built = list((root/'build').glob(f'*/*/i386-windows/{name}'))
            require(len(built) == 1, f'missing/ambiguous Wine build target {name}')
            sp.run([strip, '--strip-all', built[0], '-o', Path(tmp)/name], check=True)
            require(row['sha256'] == digest((Path(tmp)/name).read_bytes()), f'stale build: {name}')
            rows[name] = row
            pending.update(set(row['imports'] + row['delay'] + row['forward']) - rows.keys())
    require('kernelbase.dll' in rows['kernel32.dll']['imports'] and 'imm32.dll' in rows['user32.dll']['delay'],
            'unexpected W62 import graph')
    for row in rows.values():
        require(set(row['imports']+row['delay']+row['forward'])<=rows.keys(), 'missing dependencies: '+row['name'])
    manifest = dict(d3d9=backend,commit=REV, tag=TAG, configure=config, patch_sha256=digest(patch), syscalls=syscalls,
                    arm64={n: digest((win/n).read_bytes()) for n in ('wow64.dll', 'wow64win.dll')},
                    roots=roots, files=[rows[n] for n in sorted(rows)])
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(manifest, indent=2)+'\n')
    print(f'W10: {len(rows)} PE32, {sum(x["size"] for x in rows.values())} bytes; {out}')
    return files, manifest


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build', action='store_true', help='create new isolated AOTX_W10_I386_DIR from local W62')
    parser.add_argument('--manifest', type=Path, default=Path('target/w9/w103/i386_manifest.json'))
    args = parser.parse_args()
    verify(Path(os.environ.get('AOTX_W62_STAGING_DIR', Path.home()/'aotx64_staging/w62')).resolve(),
           build=args.build, out=args.manifest)
