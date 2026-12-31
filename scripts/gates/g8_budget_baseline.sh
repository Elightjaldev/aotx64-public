#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
# W1 Linux x86_64 -> RMX5051. Static totals over each frozen test corpus,
# not execution counts, .aot budgets, or a time comparison with fast-fp.
# W1-1 10394 programs: 769494 / 766178 words, 1658 vs 16762 CF inversions.
# W1-2 5377 programs: 28286 emitted audit words (manual/fault cases, both modes).
# W1-3 6532 programs: 2348903 / 2333740 words, 15680 / 15520 COMI-flow words.
exec python3 - <<'PY'
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time


def cargo(*args, **kw):
    return subprocess.check_output(['cargo', args[0], '--offline', '--locked', *args[1:]], **kw)


def timed(fn):
    start = time.perf_counter_ns()
    result = fn()
    return result, round((time.perf_counter_ns() - start) / 1e6, 3)


graph = json.loads(cargo('metadata', '--format-version', '1', '--no-deps'))
target = Path(graph['target_directory'])
loc = {}
for pkg in graph['packages']:
    root = Path(pkg['manifest_path']).parent
    paths = [p for p in root.rglob('*') if p.suffix in {'.rs', '.h', '.c', '.S', '.sh'}]
    loc[pkg['name']] = sum(len(p.read_bytes().splitlines()) for p in paths if p.is_file())

cargo('build', '--quiet', '-p', 'cli', '--bin', 'recomp-cli')
host = target / 'debug/recomp-cli'
triple = 'aarch64-linux-android'
sdk = Path.home() / 'Android/Sdk'
ndks = [Path(os.environ[k]) for k in ('ANDROID_NDK_HOME', 'ANDROID_NDK_ROOT') if os.getenv(k)]
ndks.extend(Path(os.getenv(k) or sdk) / 'ndk/26.3.11579264' for k in ('ANDROID_HOME', 'ANDROID_SDK_ROOT'))
env = os.environ.copy()
key = 'CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER'
for ndk in ndks:
    compiler = ndk / 'toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android21-clang'
    if compiler.is_file():
        env.setdefault(key, str(compiler))
        break
cargo('build', '--quiet', '-p', 'cli', '--bin', 'recomp-cli', '--target', triple, env=env)
# Never cargo clean the developer's tree; time the first and no-op checks
# against the same initially empty target directory, outside the build above.
with tempfile.TemporaryDirectory(prefix='g8-') as fresh:
    def check():
        cargo('check', '--quiet', '--workspace', '--target-dir', fresh)
    _, clean = timed(check)
    _, incremental = timed(check)
fixture = 'tests/fixtures/pe/synthetic_minimal_x64.exe'
result, inspect = timed(lambda: subprocess.check_output([host, 'inspect', fixture, '--all', '--format', 'json']))
if result != Path('tests/golden/pe_inspect/synthetic_minimal_x64.json').read_bytes():
    raise SystemExit('FAIL G8 timed inspect differs from golden')
arm = Path('target/native-arm64')
files = {'recomp-cli.host': host, 'recomp-cli.android-arm64': target / triple / 'debug/recomp-cli',
         'libaotx_rt.a': arm / 'libaotx_rt.a', 'w1_3_emitted_check.o': arm / 'w1_3_emitted_check.o'}
sizes = {name: p.stat().st_size if p.is_file() else None for name, p in files.items()}
errors = []
for name, size in sizes.items():
    if size is None and name == 'w1_3_emitted_check.o':
        print('SKIP G8 optional W1-3 measurement: run w1_3_diff to generate the corpus object')
    elif not size:
        errors.append(f'missing or empty {name}')
limit = 256 * 1024
if (sizes['libaotx_rt.a'] or 0) > limit:
    errors.append(f'libaotx_rt.a exceeds {limit} bytes')
report = dict(head=subprocess.check_output(['git', 'rev-parse', 'HEAD'], text=True).strip(),
              profile='debug', sizes_bytes=sizes, lines_by_crate=loc,
              timings_ms=dict(check_clean=clean, check_incremental=incremental, inspect=inspect),
              limits_bytes={'libaotx_rt.a': limit}, errors=errors)
out = Path('target/reports/g8_baseline.json')
out.parent.mkdir(parents=True, exist_ok=True)
out.write_text(json.dumps(report, indent=2, sort_keys=True) + '\n', encoding='utf-8')
if errors:
    raise SystemExit('FAIL G8: ' + '; '.join(errors))
print(f'PASS G8 {out}: libaotx_rt.a={sizes["libaotx_rt.a"]} <= {limit} bytes')
PY
