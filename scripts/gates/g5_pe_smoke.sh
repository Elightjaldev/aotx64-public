#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
if (( $# )) && [[ $# != 2 || $1 != --verify-map || -z ${2:-} ]]; then
    echo 'Usage: g5_pe_smoke.sh [--verify-map file.aot]' >&2
    exit 2
fi
cargo build --offline --locked --quiet -p cli --bin recomp-cli
python3 - "${CARGO_TARGET_DIR:-target}/debug/recomp-cli" <<'PY'
import hashlib, json, subprocess, sys
from pathlib import Path
cli = Path(sys.argv[1]).resolve()
fixtures = Path('tests/fixtures/pe')
golden = Path('tests/golden/pe_inspect/synthetic_minimal_x64.json').read_bytes()

def inspect(flag):
    return subprocess.check_output([cli, 'inspect', fixtures / 'synthetic_minimal_x64.exe',
                                    flag, '--format', 'json'])
if inspect('--all') != golden:
    sys.exit('FAIL G5 inspect --all differs from golden')
print('PASS G5 golden SHA-256', hashlib.sha256(golden).hexdigest())
full = json.loads(golden)
for key in ('sections', 'pdata', 'imports', 'exports', 'tls'):
    actual = json.loads(inspect('--' + key))
    if actual != {k: full[k] for k in ('sha256', 'headers', key)}:
        sys.exit(f'FAIL G5 --{key}: unexpected fields or content')
print('PASS G5 all 5 filters: headers, sha256 and exactly one requested group')
proc = subprocess.run([cli, 'inspect', fixtures / 'truncated_dos.exe', '--all', '--format', 'json'],
                      capture_output=True)
text = (proc.stdout + proc.stderr).lower()
if (proc.returncode <= 0 or proc.returncode == 101 or not proc.stderr or
        any(word in text for word in (b'panic', b'backtrace', b'stack overflow'))):
    sys.exit(f'FAIL G5 truncated DOS: exit {proc.returncode}, {text[:300]!r}')
print(f'PASS G5 truncated DOS: exit {proc.returncode}, no panic/backtrace')
PY
if (( $# )); then
    printf 'HOOK_READY --verify-map %s: no map validation until W2-1\n' "$2"
fi
