#!/usr/bin/env python3
"""Explicit publication allowlist and generic accidental-secret checks.

This is a packaging boundary, not a guarantee that arbitrary user data is safe.
Private incident identifiers are checked separately outside this repository.
"""
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
ROOT_FILES = {'README.md', 'LICENSE', 'CHANGELOG.md', 'RELEASE_NOTES.md', '.gitignore'}
DIRECTORIES = {'vowifi': '.py', 'vowifi/templates': '.sh', 'tests': '.py',
               'scripts': '.py', 'docs': '.md', 'docs/platforms': '.md',
               'examples': '.json', '.github/workflows': '.yml'}
SECRET_PATTERNS = [
    re.compile(r'gh[pousr]_[A-Za-z0-9]{20,}'),
    re.compile(r'github_pat_[A-Za-z0-9_]{30,}'),
    re.compile(r'-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----'),
    re.compile(r'(?i)(?:imei|iccid|imsi)\s*[:=]\s*["\']?\d{14,22}'),
    re.compile('/' + r'Users/[^/\s]+/'),
]


def allowed(relative):
    if relative in ROOT_FILES:
        return True
    path = Path(relative)
    return (not path.is_absolute() and '..' not in path.parts
            and DIRECTORIES.get(path.parent.as_posix()) == path.suffix)


def public_files():
    result = []
    for path in ROOT.rglob('*'):
        relative = path.relative_to(ROOT).as_posix()
        if not allowed(relative) or not path.is_file():
            continue
        if path.is_symlink():
            raise ValueError(f'Publication source must not be a symlink: {relative}')
        if path.stat().st_size > 1024 * 1024:
            raise ValueError(f'Unexpectedly large publication file: {relative}')
        result.append(path)
    return sorted(result)


def check():
    files = public_files()
    if not files:
        raise ValueError('No public source files')
    for path in files:
        body = path.read_text(encoding='utf-8')
        for pattern in SECRET_PATTERNS:
            if pattern.search(body):
                raise ValueError(f'Possible private material in {path.relative_to(ROOT)}; inspect locally')
        if path.suffix == '.md':
            for target in re.findall(r'\]\(([^\s)]+)(?:\s+"[^"]*")?\)', body):
                if re.match(r'^(?:https?://|mailto:|#)', target):
                    continue
                local = target.split('#', 1)[0]
                if local and not (path.parent / local).exists():
                    raise ValueError(f'Broken local Markdown link in {path.relative_to(ROOT)}: {local}')
    git = subprocess.run(['git', 'ls-files', '-z'], cwd=ROOT, text=True, capture_output=True)
    if git.returncode == 0:
        for relative in git.stdout.split('\0'):
            if relative and not allowed(relative):
                raise ValueError(f'Tracked file is outside publication allowlist: {relative}')
    return files


if __name__ == '__main__':
    try:
        files = check()
        print(f'Publication allowlist / text checks: OK ({len(files)} source files)')
    except (OSError, ValueError) as error:
        print(f'ERROR: {error}', file=sys.stderr)
        raise SystemExit(1)
