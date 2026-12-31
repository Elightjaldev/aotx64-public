#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
export CARGO_NET_OFFLINE=true
exec python3 -B - "$@" <<'PY'
import argparse
import json
from pathlib import Path
import re
import subprocess
import sys

sys.path.insert(0, str(Path('scripts/gates').resolve()))
from g9_audit_check import snapshot

parser = argparse.ArgumentParser(prog='run_all.sh')
parser.add_argument('task', type=Path)
parser.add_argument('--report', type=Path)
parser.add_argument('--fast', action='store_true', help='reuse existing ARM64 artifacts; skip G7')
parser.add_argument('--require-audit', action='store_true', help='fail if no independent audit exists')
parser.add_argument('--audit-report', type=Path, help='explicit independent audit (must exist)')
args = parser.parse_args()
try:
    task_id = json.loads(args.task.read_text(encoding='utf-8'))['task_id']
    if not isinstance(task_id, str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]*', task_id):
        parser.error('invalid task_id')
except (OSError, KeyError, TypeError, ValueError) as error:
    parser.error(str(error))
report = args.report or Path('tasks/reports') / f'{task_id}.gates.json'
audit = args.audit_report or Path('tasks/reports') / f'{task_id}.audit.json'
if report.resolve() in (args.task.resolve(), audit.resolve()):
    parser.error('report cannot overwrite the task or audit')
commands = {
    'G0': ['scripts/gates/g0_scope_guard.py', str(args.task)],
    'G1': ['scripts/gates/g1_build_lint.sh'],
    'G2': ['scripts/gates/g2_abi_audit.sh', '--self-test', '--require-scan'],
    'G3': ['scripts/gates/g3_determinism.sh'],
    'G4': ['scripts/gates/g4_safety_tests.sh'],
    'G5': ['scripts/gates/g5_pe_smoke.sh'],
    'G6': ['scripts/gates/g6_oracle_selftest.sh'],
    'G7': ['scripts/gates/g7_device_smoke.sh'],
    'G8': ['scripts/gates/g8_budget_baseline.sh'],
    'G9': ['scripts/gates/g9_audit_check.py', str(args.task)],
}
if args.audit_report:
    commands['G9'].extend(['--audit-report', str(args.audit_report)])
elif not args.require_audit:
    commands['G9'].append('--allow-pending')


def run(gate):
    command = commands[gate]
    try:
        proc = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                              text=True, errors='replace')
        code, output = proc.returncode, proc.stdout
    except OSError as error:
        code, output = 127, str(error)
    lines = output.splitlines()
    skips = [line for line in lines if line.startswith('SKIP ')]
    # Sanitizer availability and an optional W1 corpus measurement aren't
    # substitutes for, or prerequisites of, the respective mandatory checks.
    partial = gate in ('G4', 'G8') and any(line.startswith(f'PASS {gate} ') for line in lines)
    status = 'FAIL' if code else 'SKIP' if skips and not partial else 'PASS'
    row = {'status': status, 'exit_code': code, 'command': command}
    if gate == 'G0':
        try:
            row['scope'] = json.loads(output)
        except ValueError:
            row.update(status='FAIL', exit_code=1)
    if row['exit_code']:
        row['diagnostics'] = lines[-25:]
        print('\n'.join(lines[-25:]), file=sys.stderr)
    checks = [line for line in lines if line.startswith(('PASS ', 'WARN ', 'llvm-objdump:'))]
    if checks:
        row['checks'] = checks
    if skips:
        row['skips'] = skips
    return row


def skip(gate, why):
    return {'status': 'SKIP', 'exit_code': None, 'command': commands[gate],
            'skips': [f'SKIP {gate} {why}']}


results = {}
print('Gate  Status  Exit')
for gate in commands:
    if gate != 'G0' and results['G0']['exit_code']:
        # Never build a dependency graph that failed the scope check.
        row = skip(gate, 'blocked_by_G0')
    elif gate == 'G7' and args.fast:
        row = skip(gate, '--fast: device build and smoke not run')
    else:
        # On a cold checkout G7 creates the native archive needed for G2.
        # Reuse its real result instead of running the NDK/device smoke twice.
        if gate == 'G2' and not args.fast and not Path('target/native-arm64/libaotx_rt.a').is_file():
            results['G7'] = run('G7')
        row = results[gate] if gate in results else run(gate)
    results[gate] = row
    rc = row['exit_code']
    print(f"{gate:5} {row['status']:6}  {rc if rc is not None else '-'}", flush=True)
    for reason in row.get('skips', []):
        print(f'  {reason}')

# Keep the keyed G0-G3 interface and expose a stable ordered result array.
rows = [{'gate': gate, 'status': results[gate]['status'], 'exit_code': results[gate]['exit_code'],
         'skips': results[gate].get('skips', [])} for gate in commands]
failed = any(row['status'] == 'FAIL' for row in rows)
summary = {'task_id': task_id, **snapshot(), 'results': rows,
           'gates': {gate: results[gate] for gate in commands}, 'exit_code': int(failed)}
report.parent.mkdir(parents=True, exist_ok=True)
report.write_text(json.dumps(summary, indent=2, ensure_ascii=False) + '\n', encoding='utf-8')
print(f'Report: {report}')
sys.exit(int(failed))
PY
