#!/usr/bin/env python3
"""Validate an independent audit, not the implementer's own result file.

Default report: tasks/reports/<task_id>.audit.json. The auditor supplies
mode=read_only_audit, task_id, verdict, diff_sha256 and a findings array.
A critical/high finding needs an explicit resolution. Optional head and
untracked_sha256 bind a report to the base commit and new source files too.
A matching report is a consistency check, not proof of auditor identity.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]


def git(*args):
    return subprocess.check_output(['git', *args], cwd=ROOT)


def snapshot():
    head = git('rev-parse', 'HEAD').decode().strip()
    digest = hashlib.sha256(git('diff', 'HEAD')).hexdigest()
    # git diff HEAD excludes untracked files. Keep this second digest separate
    # so the first one can always be reproduced with git diff HEAD | sha256sum.
    new = {}
    for raw in git('ls-files', '-z', '--others', '--exclude-standard').split(b'\0'):
        if not raw or raw.startswith(b'tasks/reports/'):
            continue
        name = os.fsdecode(raw)
        path = ROOT / name
        if path.is_symlink():
            mode, data = 'link', os.fsencode(os.readlink(path))
        elif path.is_file():
            mode = 'executable' if path.stat().st_mode & 0o111 else 'file'
            data = path.read_bytes()
        else:
            raise ValueError(f'not a file: {name}')
        new[name] = [mode, hashlib.sha256(data).hexdigest()]
    extra = json.dumps(new, sort_keys=True, separators=(',', ':')).encode()
    return dict(head=head, diff_sha256=digest, untracked_sha256=hashlib.sha256(extra).hexdigest(),
                untracked_count=len(new))


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def unique_fields(pairs):
    data = {}
    for key, value in pairs:
        require(key not in data, f'duplicate key: {key}')
        data[key] = value
    return data


def validate(report, task_id, state):
    require(isinstance(report, dict), 'expected JSON object')
    require(report.get('mode') == 'read_only_audit', 'mode must be read_only_audit')
    require(report.get('task_id') == task_id, 'task_id mismatch')
    require(report.get('verdict') in ('PASS', 'PASS_WITH_NOTES', 'BLOCK'), 'invalid verdict')
    require(report['verdict'] != 'BLOCK', 'auditor verdict BLOCK')
    require(report.get('diff_sha256') == state['diff_sha256'], 'diff_sha256 mismatch')
    for field in ('head', 'untracked_sha256'):
        if field in report:
            require(report[field] == state[field], f'{field} mismatch')
    require('findings' in report or 'violations' in report, 'missing findings array')
    for key in ('findings', 'violations', 'issues'):
        entries = report.get(key, [])
        require(isinstance(entries, list), f'{key} must be an array')
        for finding in entries:
            require(isinstance(finding, dict), 'invalid finding')
            severity = str(finding.get('severity', '')).strip().lower()
            require(severity in ('critical', 'high', 'medium', 'low', 'info'), 'invalid severity')
            if severity not in ('critical', 'high'):
                continue
            # Conservatively include issues without an INV tag, too. Never
            # accept a string such as "false" as a truthy resolution.
            closed = str(finding.get('status', '')).strip().lower() in ('closed', 'resolved', 'fixed')
            if 'resolved' in finding:
                closed = finding['resolved'] is True and ('status' not in finding or closed)
            require(closed, f'unresolved {severity}: {finding.get("invariant", "unspecified")}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('task', type=Path)
    parser.add_argument('--audit-report', type=Path)
    parser.add_argument('--allow-pending', action='store_true',
                        help='orchestrator only: missing default audit in implement mode is SKIP')
    args = parser.parse_args()
    task = json.loads(args.task.read_text(encoding='utf-8'))
    task_id = task['task_id']
    require(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]*', task_id), 'invalid task_id')
    path = args.audit_report or ROOT / 'tasks/reports' / f'{task_id}.audit.json'
    if (args.allow_pending and args.audit_report is None and task.get('mode') == 'implement'
            and not os.path.lexists(path)):
        print('SKIP G9 pending_independent_audit')
        return
    report = json.loads(path.read_text(encoding='utf-8'), object_pairs_hook=unique_fields)
    state = snapshot()
    validate(report, task_id, state)
    if state['untracked_count'] and 'untracked_sha256' not in report:
        print('WARN G9 tracked diff only: untracked files not bound to this report')
    print(f'PASS G9 {task_id} {report["verdict"]} diff_sha256={state["diff_sha256"]}')


if __name__ == '__main__':
    try:
        main()
    except (OSError, KeyError, TypeError, ValueError, subprocess.CalledProcessError) as error:
        sys.exit(f'FAIL G9: {error}')
