#!/usr/bin/env python3
"""Stable build ID independent of archive timestamps, checkout path and Git metadata."""
import hashlib
from pathlib import Path

root = Path(__file__).resolve().parent.parent
h = hashlib.sha256()
paths = [root / 'go.mod', root / 'Makefile']
if (root / 'go.sum').is_file():
    paths.append(root / 'go.sum')
for directory in ('cmd', 'internal', 'pkg', 'deploy', 'integrations'):
    paths.extend(p for p in (root / directory).rglob('*') if p.is_file()
                 and not p.name.endswith(('_test.go', '.pyc')) and '__pycache__' not in p.parts)
for p in sorted(paths):
    h.update(p.relative_to(root).as_posix().encode() + b'\0')
    h.update(p.read_bytes() + b'\0')
print(h.hexdigest()[:16])
