#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
cargo test --workspace --offline --locked
python3 - <<'PY'
from pathlib import Path
import re
import sys

# Mask comments and strings before balancing braces. Skip only a standalone
# #[cfg(test)] item, not the rest of the file after the first test module.
token = re.compile(r'''//[^\n]*|/\*|(?:b?r)(?P<h>\#+)?".*?"(?(h)(?P=h))|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\\n])' ''', re.S | re.X)
cfg = re.compile(r'#\s*\[\s*cfg\s*\(\s*test\s*\)\s*\]')

def production(text):
    blank = list(text)
    def erase(i, j):
        blank[i:j] = re.sub(r'[^\n]', ' ', text[i:j])
    pos = 0
    while match := token.search(text, pos):
        pos = match.end()
        if match[0] == '/*':
            depth = 1
            for mark in re.finditer(r'/\*|\*/', text[pos:]):
                depth += 1 if mark[0] == '/*' else -1
                if not depth:
                    pos += mark.end()
                    break
            else:
                sys.exit('FAIL G4 unterminated comment')
        erase(match.start(), pos)
    code = ''.join(blank)
    pos = 0
    while match := cfg.search(code, pos):
        depth = 0
        for i in range(match.end(), len(code)):
            if code[i] == '{':
                depth += 1
            elif code[i] == '}':
                depth -= 1
            if not depth and code[i] in ';}':
                pos = i + 1
                erase(match.start(), pos)
                break
        else:
            sys.exit('FAIL G4 incomplete cfg(test) block')
    return ''.join(blank)

bad = re.compile(r'\.\s*(?:unwrap|expect)\s*\(')
probe = production('#[cfg(test)] mod tests { fn t(){ x.unwrap(); } } fn f(){ x.expect("fail"); }')
if len(bad.findall(probe)) != 1 or 'expect' not in probe:
    sys.exit('FAIL G4 cfg(test) scanner self-test')
for crate in ('pe-parser', 'guest-ir'):
    paths = sorted((Path('crates') / crate / 'src').rglob('*.rs'))
    if not paths:
        sys.exit(f'FAIL G4 no sources for {crate}')
    for path in paths:
        code = production(path.read_text(encoding='utf-8'))
        if match := bad.search(code):
            line = code.count('\n', 0, match.start()) + 1
            sys.exit(f'FAIL G4 unwrap/expect: {path}:{line}')
    print(f'PASS G4 {crate}: {len(paths)} production files, no unwrap/expect calls')
PY
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
export ASAN_OPTIONS=halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1
flags=(-O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=all)
runner=''
if [[ $(uname -m) == x86_64 && $(uname -s) == Linux ]]; then
    for compiler in "${CC:-cc}" clang gcc; do
        command -v "$compiler" >/dev/null || continue
        # Probe compiler and runtime separately; a runner defect is never a SKIP.
        if "$compiler" "${flags[@]}" -x c - -o "$work/probe" <<< 'int main(void){return 0;}' \
                >"$work/build.log" 2>&1 && "$work/probe" >"$work/probe.log" 2>&1; then
            runner=$compiler
            break
        fi
    done
fi
if [[ -z $runner ]]; then
    echo 'SKIP G4 ASan/UBSan: no supported Linux x86_64 host compiler/runtime'
else
    "$runner" "${flags[@]}" crates/runtime-core/native/w1_host_x64.c -o "$work/runner"
    python3 - "$work/runner" <<'PY'
import struct, subprocess, sys
# One built-in trusted probe: mov eax, 42; ret.
code = bytes.fromhex('b8 2a 00 00 00 c3')
packet = struct.pack('<3I16Q', 1, len(code), 2, *([0] * 16)) + code
row = struct.unpack('<17Q2I', subprocess.check_output([sys.argv[1]], input=packet, timeout=15))
if row[1] != 42 or not row[0] or row[5] != row[0]:
    sys.exit('FAIL G4 sanitizer smoke: unexpected RAX or RSP')
print('PASS G4 ASan/UBSan: w1_host_x64 returned 42 with intact guest RSP')
PY
fi
echo 'PASS G4 safety tests'
