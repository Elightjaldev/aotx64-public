#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
# Keep both regular scans and synthetic checks on exactly the same code path.
exec python3 - "$@" <<'PY'
import argparse
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

EXPECTED = (
    'ABI_VERSION=1',
    'ThreadContext: size=0x340 (832), align=64',
    'AotHeaderV1: size=0x100 (256), align=8',
    'FnDirEntryV1: size=0x20 (32), align=4',
)
# Optional objdump address and either one 32-bit word or four raw bytes.
INSTRUCTION = re.compile(
    r'^\s*(?:(?:0x)?[0-9a-f]+:\s*(?:(?:[0-9a-f]{8}|(?:[0-9a-f]{2}\s+){4})\s*)?)?'
    r'[a-z][\w.]*\s+(.+)$', re.I)
REGISTER = re.compile(r'(?<![\w.$])[xw]18(?![\w.$])', re.I)


def uses_x18(line):
    code = re.split(r';|//', line, maxsplit=1)[0].rstrip()
    code = re.sub(r'<[^>]*>', '', code)  # symbolic branch targets
    match = INSTRUCTION.match(code)
    return bool(match and REGISTER.search(match[1]))


# Mask comments and literals without changing line numbers. Rust block comments nest.
TOKEN = re.compile(r'//[^\n]*|/\*|(?:b?r)(?P<hash>#+)?".*?"(?(hash)(?P=hash))|'
                   r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\\n])\'', re.S)


def mask_source(text):
    chars = list(text)
    pos = 0
    while (token := TOKEN.search(text, pos)):
        pos = token.end()
        if token[0] == '/*':
            depth = 1
            for mark in re.finditer(r'/\*|\*/', text[pos:]):
                depth += 1 if mark[0] == '/*' else -1
                if not depth:
                    pos += mark.end()
                    break
            else:
                raise ValueError('unterminated block comment')
        chars[token.start():pos] = re.sub(r'[^\n]', ' ', text[token.start():pos])
    return ''.join(chars)


def wx_lines(source):
    code = mask_source(source)
    # Semicolons/braces delimit statements. Keep multiline calls and bitmasks intact.
    for stmt in re.finditer(r'[^;{}]+', code):
        flags = list(re.finditer(r'\bPROT_(?:WRITE|EXEC)\b', stmt[0]))
        if len({f[0] for f in flags}) == 2:
            yield 1 + code.count('\n', 0, stmt.start() + flags[0].start())


def self_test():
    registers = [
        ('mov x18, x0', True), ('ldr w0, [x18, #0x10]', True),
        ('add x0, x1, w18', True), ('8: aa0003f2  mov x18, x0', True),
        ('  10: 00 00 00 00  str w0, [x1, w18, sxtw]', True),
        ('ldr x0, [x28, #0x18]', False), ('// note about x18', False),
        ('0x0018: d503201f nop ; x18', False), ('0x0018', False),
        ('18: ldr x0, [x28, #24] // w18', False), ('b 0x18 <x18>', False),
        ('mov x180, x1', False), ('mov x0, x1 ; x18', False),
    ]
    protections = [
        ('PROT_WRITE | PROT_EXEC', True), ('PROT_EXEC|PROT_WRITE', True),
        ('mmap(p, n, libc::PROT_WRITE |\n PROT_READ | /* ok */ PROT_EXEC, f);', True),
        ('mprotect(p,n,PROT_EXEC\n | PROT_WRITE);', True),
        ('// PROT_WRITE | PROT_EXEC\nPROT_EXEC', False),
        ('/* PROT_EXEC | PROT_WRITE */', False),
        ('"PROT_WRITE | PROT_EXEC"', False), ('PROT_WRITE | PROT_EXECUTABLE', False),
        ('mmap(p,n,PROT_WRITE); mmap(p,n,PROT_EXEC);', False),
        ('PROT_WRITE /* PROT_EXEC */ | PROT_READ', False),
    ]
    for cases, check in ((registers, uses_x18), (protections, lambda s: bool(list(wx_lines(s))))):
        for sample, expected in cases:
            if check(sample) != expected:
                sys.exit(f'FAIL self-test: {sample!r}, expected {expected}')
    print(f'PASS self-test: x18={len(registers)}, W^X={len(protections)}', flush=True)


def objdump():
    home = Path.home() / 'Android/Sdk'
    roots = [Path(os.getenv('ANDROID_HOME') or home), Path(os.getenv('ANDROID_SDK_ROOT') or home), home]
    ndks = [sdk / 'ndk/26.3.11579264' for sdk in roots]
    ndks += [Path(os.environ[k]) for k in ('ANDROID_NDK_HOME', 'ANDROID_NDK_ROOT') if os.getenv(k)]
    tools = [str(p) for root in ndks for p in sorted(root.glob('toolchains/llvm/prebuilt/*/bin/llvm-objdump'))]
    tools += [os.getenv('LLVM_OBJDUMP'), shutil.which('llvm-objdump'), '/usr/bin/llvm-objdump']
    for tool in dict.fromkeys(tools):
        if not tool:
            continue
        try:
            info = subprocess.check_output([tool, '--version'], text=True, stderr=subprocess.STDOUT)
        except (OSError, subprocess.CalledProcessError):
            continue
        if re.search(r'^\s*(?:aarch64|arm64)\s+-', info, re.M | re.I):
            return tool
    return None


def scan_object(tool, path):
    dump = subprocess.check_output([tool, '-d', '--no-show-raw-insn', str(path.resolve())], text=True)
    formats = re.findall(r'file format (\S+)', dump)
    if not formats or not all(re.search('aarch64|arm64', fmt, re.I) for fmt in formats):
        sys.exit(f'FAIL x18: expected AArch64 object(s): {path}')
    lines = [line for line in dump.splitlines() if re.match(r'^\s*(?:0x)?[\da-f]+:', line, re.I)]
    if not lines or any('<unknown>' in line for line in lines):
        sys.exit(f'FAIL x18: empty or incomplete disassembly: {path}')
    for line in lines:
        if uses_x18(line):
            sys.exit(f'FAIL x18: {path}: {line.strip()}')
    print(f'PASS x18: {path} ({len(lines)} instructions)')


def main():
    parser = argparse.ArgumentParser(prog='g2_abi_audit.sh')
    parser.add_argument('--self-test', action='store_true', help='also run scanner fixtures')
    parser.add_argument('--scan', type=Path, action='append', default=[], help='additional AArch64 object or binary')
    parser.add_argument('--auto-discover', action='store_true', help='also discover when --scan is supplied')
    parser.add_argument('--scan-dir', type=Path, action='append', help='replace default roots for discovery')
    parser.add_argument('--require-scan', action='store_true', help='fail if no objects or no disassembler')
    args = parser.parse_args()
    if args.self_test:
        self_test()
    subprocess.run(['cargo', 'test', '-p', 'abi-defs'], check=True)
    abi = subprocess.check_output(['cargo', 'run', '--quiet', '-p', 'cli', '--', '--abi-check'], text=True)
    for expected in EXPECTED:
        if abi.splitlines().count(expected) != 1:
            sys.exit(f'FAIL ABI: expected exactly once: {expected}')
    print('PASS ABI v1: 4 exact lines')
    sources = 0
    for path in sorted(Path('crates').rglob('*')):
        if not path.is_file() or {'docs', 'spec'} & set(path.parts):
            continue
        if path.suffix.lower() not in {'.rs', '.c', '.cc', '.cpp', '.cxx', '.h', '.hpp', '.s', '.asm', '.inc'}:
            continue
        sources += 1
        for line in wx_lines(path.read_text(encoding='utf-8')):
            sys.exit(f'FAIL W^X: {path}:{line}: PROT_WRITE and PROT_EXEC in one statement')
    if not sources:
        sys.exit('FAIL W^X: no source files')
    print(f'PASS W^X: {sources} source files')
    objects = set()
    if args.scan_dir or args.auto_discover or not args.scan:
        for root in args.scan_dir or [Path('crates/runtime-core')]:
            objects.update(p for p in root.rglob('*') if p.suffix in {'.o', '.a', '.aot'} and p.is_file())
        if not args.scan_dir:
            root = Path('target/native-arm64')
            for glob in ('libaotx_rt.a', 'rt_*.o', 'w1_runner.o', 'w1_2_runner.o',
                         'w1_3_runner.o', 'w*_emitted_check.o'):
                objects.update(p for p in root.glob(glob) if p.is_file())
    for path in args.scan:
        if not path.is_file():
            sys.exit(f'FAIL --scan: not a file: {path}')
        objects.add(path)
    tool = objdump() if objects else None
    if not tool:
        reason = 'no llvm-objdump with AArch64 support' if objects else 'no ARM64 objects discovered'
        if args.require_scan:
            sys.exit(f'FAIL x18: {reason}')
        print(f'SKIP x18: {reason}')
        return
    print(f'llvm-objdump: {tool}')
    for path in sorted(objects):
        scan_object(tool, path)


try:
    main()
except (OSError, ValueError, subprocess.CalledProcessError) as error:
    sys.exit(f'FAIL G2: {error}')
PY
