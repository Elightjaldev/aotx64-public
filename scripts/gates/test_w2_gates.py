#!/usr/bin/env python3
"""Local regression probes. Use an isolated checkout/index; never edit real inputs."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
GATES = Path('scripts/gates')


def check(cmd, code, contains, cwd, env):
    p = subprocess.run(cmd, cwd=cwd, env=env, text=True, stdout=subprocess.PIPE,
                       stderr=subprocess.STDOUT, errors='replace')
    if p.returncode != code or contains not in p.stdout:
        sys.exit(f'FAIL {cmd} expected exit={code}, {contains!r}; got {p.returncode}: {p.stdout[-800:]}')
    print(f'PASS {Path(cmd[0]).name} exit={code}: {contains}')


def scope_tests(tmp):
    tree = tmp / 'work'
    tree.mkdir()
    git_dir = subprocess.check_output(['git', 'rev-parse', '--absolute-git-dir'], cwd=ROOT, text=True).strip()
    env = dict(os.environ, GIT_DIR=git_dir, GIT_WORK_TREE=str(tree),
               GIT_INDEX_FILE=str(tmp / 'index'), GIT_OPTIONAL_LOCKS='0', CARGO_NET_OFFLINE='true')
    # checkout-index writes only the scratch directory. The real index, refs,
    # manifests, spec and lockfile are not used as mutation targets.
    for args in (['read-tree', 'HEAD'], ['checkout-index', '--all']):
        subprocess.run(['git', *args], cwd=tree, env=env, check=True)
    script = GATES / 'g0_scope_guard.py'
    shutil.copyfile(ROOT / script, tree / script)
    task = tmp / 'scope.json'
    allowed = ['scripts/gates/**', 'crates/*/Cargo.toml', 'Cargo.lock', 'spec/**']
    scope = dict(allowed_paths=allowed, forbidden_paths=['spec/**'], max_diff_lines=2200,
                 allow_new_deps=False)

    def probe(code, reason):
        task.write_text(json.dumps({'scope': scope}), encoding='utf-8')
        check([script, task], code, reason, tree, env)

    root = tree / 'Cargo.toml'
    original = root.read_text(encoding='utf-8')
    root.write_text(original + '\n', encoding='utf-8')
    probe(1, 'outside allowed_paths: Cargo.toml')
    allowed.append('Cargo.toml')
    probe(0, '"external_packages": 0')
    dummy = tree / 'spec/probe-only'
    dummy.write_text('test\n', encoding='utf-8')
    probe(1, 'forbidden_paths: spec/probe-only')
    dummy.unlink()
    unused = 'w20-nonexistent-external-probe = "99.99.99"\n'
    root.write_text(original + '\n[workspace.dependencies.w20-nonexistent-external-probe]\n'
                    'version = "99.99.99"\n', encoding='utf-8')
    probe(1, 'non-local dependency')
    root.write_text(original, encoding='utf-8')
    cli = tree / 'crates/cli/Cargo.toml'
    old = cli.read_text(encoding='utf-8')
    cli.write_text(old.replace('[dependencies]', '[dependencies]\n' + unused), encoding='utf-8')
    probe(1, 'allow_new_deps=false: cargo metadata')
    cli.write_text(old, encoding='utf-8')
    nested = tree / GATES / 'Cargo.toml'
    nested.write_text('', encoding='utf-8')
    probe(1, 'not a workspace manifest')
    nested.unlink()
    scope['max_diff_lines'] = 0
    scope['allowed_paths'].append('outside.txt')
    (tree / 'outside.txt').write_text('line\n', encoding='utf-8')
    probe(1, 'max_diff_lines:')


def audit_tests(tmp):
    task, report = tmp / 'task.json', tmp / 'mock.json'
    task.write_text(json.dumps({'task_id': 'probe', 'mode': 'implement'}), encoding='utf-8')
    cmd = [GATES / 'g9_audit_check.py', task, '--audit-report', report]

    def probe(code, reason):
        check(cmd, code, reason, ROOT, os.environ)

    probe(1, 'FAIL G9')
    report.write_text('{', encoding='utf-8')
    probe(1, 'FAIL G9')
    digest = hashlib.sha256(subprocess.check_output(['git', 'diff', 'HEAD'], cwd=ROOT)).hexdigest()
    base = dict(task_id='probe', mode='read_only_audit', verdict='PASS', diff_sha256=digest, findings=[])
    for change, reason in [({'task_id': 'other'}, 'task_id mismatch'),
                           ({'mode': 'implement'}, 'mode must be'),
                           ({'diff_sha256': '0' * 64}, 'diff_sha256 mismatch'),
                           ({'verdict': 'BLOCK'}, 'verdict BLOCK'),
                           ({'findings': [{'severity': 'critical', 'invariant': 'INV-1'}]}, 'unresolved critical'),
                           ({'findings': [{'severity': 'HIGH', 'invariant': 'INV-8', 'resolved': False}]}, 'unresolved high'),
                           ({'verdict': 'PASS_WITH_NOTES'}, 'PASS G9 probe PASS_WITH_NOTES'),
                           ({}, 'PASS G9 probe PASS ')]:
        report.write_text(json.dumps({**base, **change}), encoding='utf-8')
        probe(0 if reason.startswith('PASS') else 1, reason)


if __name__ == '__main__':
    with tempfile.TemporaryDirectory(prefix='w20-checks-') as name:
        tmp = Path(name)
        scope_tests(tmp)
        empty = tmp / 'empty'
        empty.mkdir()
        check([GATES / 'g2_abi_audit.sh', '--require-scan', '--scan-dir', empty],
              1, 'FAIL x18: no ARM64 objects discovered', ROOT, os.environ)
        audit_tests(tmp)
    if tmp.exists():
        sys.exit('FAIL probe cleanup')
    print('PASS temporary checkout, index and mock audit removed')
