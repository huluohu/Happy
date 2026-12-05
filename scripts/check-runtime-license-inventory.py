#!/usr/bin/env python3
"""Match retained license evidence to a concrete Go binary, not a legal clearance."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
root = Path(__file__).resolve().parents[1]
base = root / 'docs/reference/licenses/runtime'
manifest = json.loads((base / 'inventory.json').read_text())
actual = {}
for line in subprocess.check_output([os.environ.get('GO', 'go'), 'version', '-m', sys.argv[1]], text=True).splitlines():
    parts = line.split()
    if parts and parts[0] == 'dep':
        actual[parts[1]] = parts[2]
for module, version in actual.items():
    item = manifest['modules'][module]
    assert item['version'] == version, 'version drift: ' + module
    assert item['files'], 'missing notice: ' + module
    for name, digest in item['files'].items():
        assert hashlib.sha256((base / name).read_bytes()).hexdigest() == digest, name
print(f'PASS: retained upstream root notices for {len(actual)} linked modules; not full distribution/legal clearance')
