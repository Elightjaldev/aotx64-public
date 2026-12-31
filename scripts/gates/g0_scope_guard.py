#!/usr/bin/env python3
"""G0: check the whole working tree (index, tracked edits and untracked files)."""
import argparse
import fnmatch
import functools
import json
import os
from pathlib import Path
import stat
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]


def git(*args):
    data = subprocess.check_output(['git', *args], cwd=ROOT)
    return data.rstrip(b'\0').split(b'\0') if data else []


def matches(path, pattern):
    # Only a complete ** component can cross separators; it may match zero dirs.
    parts, glob = path.split('/'), pattern.split('/')

    @functools.lru_cache(None)
    def visit(i, j):
        if j == len(glob):
            return i == len(parts)
        if glob[j] == '**':
            return visit(i, j + 1) or (i < len(parts) and visit(i + 1, j))
        return (i < len(parts) and fnmatch.fnmatchcase(parts[i], glob[j])
                and visit(i + 1, j + 1))

    return visit(0, 0)


def new_lines(path):
    file = ROOT / path
    mode = file.lstat().st_mode
    if stat.S_ISLNK(mode):
        return 1  # Git stores the link target, never read through the link.
    if not stat.S_ISREG(mode):
        raise ValueError(f'not a regular file: {path}')
    with file.open('rb') as stream:
        if b'\0' in stream.read(8000):
            return 0
        stream.seek(0)
        return sum(1 for _ in stream)


def check_local_dependencies(changed):
    """Only workspace members under crates/ are eligible path targets.

    Also inspect declarations: unused workspace entries and patches need not
    appear in the resolved graph. Never regenerate the lockfile in a gate.
    """
    import tomllib
    proc = subprocess.run(['cargo', 'metadata', '--offline', '--locked', '--format-version', '1'],
                          cwd=ROOT, capture_output=True, text=True, errors='replace')
    if proc.returncode:
        raise ValueError(f'cargo metadata --offline --locked: {proc.stderr.strip()[:600]}')
    graph = json.loads(proc.stdout)
    members = set(graph['workspace_members'])
    manifests = set()
    for pkg in graph['packages']:
        path = Path(pkg['manifest_path']).resolve()
        if (pkg['source'] is not None or pkg['id'] not in members
                or not path.is_relative_to(ROOT / 'crates')):
            raise ValueError(f'external or non-workspace package: {pkg["name"]}')
        manifests.add(path)
    if not manifests or len(manifests) != len(members):
        raise ValueError('incomplete Cargo workspace')
    valid = manifests | {ROOT / 'Cargo.toml', ROOT / 'Cargo.lock'}
    for name in sorted(changed):
        if ROOT / name not in valid:
            raise ValueError(f'not a workspace manifest or lockfile: {name}')
    for pkg in graph['packages']:
        for dep in pkg['dependencies']:
            if (dep['source'] is not None or not dep.get('path') or
                    (Path(dep['path']) / 'Cargo.toml').resolve() not in manifests):
                raise ValueError(f'external dependency: {pkg["name"]} -> {dep["name"]}')
    for manifest in sorted(manifests | {ROOT / 'Cargo.toml'}):
        doc = tomllib.loads(manifest.read_text(encoding='utf-8'))
        groups = [doc.get('replace', {}), *doc.get('patch', {}).values()]
        for section in [doc, doc.get('workspace', {}), *doc.get('target', {}).values()]:
            for key in ('dependencies', 'dev-dependencies', 'build-dependencies',
                        'dev_dependencies', 'build_dependencies'):
                groups.append(section.get(key, {}))
        for group in groups:
            for name, spec in group.items():
                if (not isinstance(spec, dict) or {'registry', 'registry-index', 'git'} & spec.keys()
                        or (spec.get('workspace') is not True and
                            ('path' not in spec or (manifest.parent / spec['path'] / 'Cargo.toml').resolve()
                             not in manifests))):
                    raise ValueError(f'non-local dependency in {manifest.relative_to(ROOT)}: {name}')
    return {'workspace_packages': len(members), 'external_packages': 0}


def audit(scope):
    allowed, forbidden = scope['allowed_paths'], scope['forbidden_paths']
    limit, deps = scope['max_diff_lines'], scope['allow_new_deps']
    if (type(limit) is not int or limit < 0 or type(deps) is not bool
            or any(not isinstance(group, list) or not all(isinstance(p, str) and p for p in group)
                   for group in (allowed, forbidden))):
        raise ValueError('invalid task scope')

    paths, untracked = set(), set()
    records = iter(git('status', '--porcelain=v1', '-z', '--untracked-files=all', '--find-renames'))
    for record in records:
        code, path = record[:2], os.fsdecode(record[3:])
        paths.add(path)
        if b'R' in code or b'C' in code:
            paths.add(os.fsdecode(next(records)))  # -z gives destination first
        if code == b'??':
            untracked.add(path)
    paths.update(map(os.fsdecode, git('diff', '--name-only', '-z', '--no-renames', 'HEAD', '--')))

    added = deleted = 0
    stats = iter(git('diff', '--numstat', '-z', '--find-renames', 'HEAD', '--'))
    for record in stats:
        plus, minus, name = record.split(b'\t', 2)
        if not name:  # NUL-delimited rename has two extra path records.
            next(stats)
            next(stats)
        if plus != b'-':  # binary files have no text line count
            added += int(plus)
            deleted += int(minus)
    extra = sum(new_lines(path) for path in untracked)
    total = added + deleted + extra
    errors = []
    for path in sorted(paths):
        if any(matches(path, p) for p in forbidden):
            errors.append(f'forbidden_paths: {path}')
        elif not any(matches(path, p) for p in allowed):
            errors.append(f'outside allowed_paths: {path}')
    cargo = {path for path in paths if Path(path).name in ('Cargo.toml', 'Cargo.lock')}
    metadata = {}
    if cargo and not deps:
        try:
            metadata = check_local_dependencies(cargo)
        except (ImportError, OSError, TypeError, KeyError, ValueError, AttributeError) as error:
            errors.append(f'allow_new_deps=false: {error}')
    if total > limit:
        errors.append(f'max_diff_lines: {total} > {limit}')
    return {'gate': 'G0', 'status': 'FAIL' if errors else 'PASS', 'files': sorted(paths),
            **metadata, 'added': added, 'deleted': deleted, 'untracked_lines': extra,
            'diff_lines': total, 'max_diff_lines': limit, 'errors': errors}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('task', type=Path)
    parser.add_argument('--json-out', type=Path)
    args = parser.parse_args()
    try:
        result = audit(json.loads(args.task.read_text(encoding='utf-8'))['scope'])
    except (OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError, StopIteration) as error:
        result = {'gate': 'G0', 'status': 'FAIL', 'errors': [str(error)]}
    data = json.dumps(result, indent=2) + '\n'
    if args.json_out:
        args.json_out.write_text(data, encoding='utf-8')
    else:
        sys.stdout.write(data)
    return int(result['status'] != 'PASS')


if __name__ == '__main__':
    sys.exit(main())
