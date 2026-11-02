#!/usr/bin/env python3
"""Validate generated candidate archives; never treats a checksum as scan approval."""
import hashlib
import json
import sys
import tarfile
from pathlib import Path

root = Path('bin/packages')
version = sys.argv[1]
expected_go = 'go' + Path('.go-version').read_text().strip()
archives = sorted(root.glob('happy-' + version + '-*.tar.gz'))
assert len(archives) == 4, 'Expected four Linux/macOS candidates'
for path in archives:
    with tarfile.open(path) as archive:
        members = archive.getmembers()
        assert not any(Path(m.name).name.startswith('._') for m in members), 'AppleDouble metadata must not enter artifacts'
        assert all(not Path(m.name).is_absolute() and '..' not in Path(m.name).parts for m in members), 'Unsafe archive path'
        files = {Path(m.name).name: m for m in members if m.isfile()}
        packaged_paths = {m.name for m in members if m.isfile()}
        for name in ('rollback.md', 'local-identity.md', 'password-policy.md'):
            assert path.name.removesuffix('.tar.gz') + '/' + name not in packaged_paths, 'Stale legacy root documentation: ' + name
        for name in ('rollback.md', 'local-identity.md', 'password-policy.md'):
            assert path.name.removesuffix('.tar.gz') + '/docs/' + name in packaged_paths, 'Missing relative documentation path: docs/' + name
        for name in ('happy', 'README.md', 'rollback.md', 'local-identity.md', 'password-policy.md', 'core.cdx.json', 'web.cdx.json', 'Vue-MIT.txt', 'ip2region-MIT.md', 'go-x-crypto-LICENSE.md', 'go-x-text-LICENSE.md', 'go-x-sys-LICENSE.md'):
            assert name in files, 'Missing ' + name
        core = json.loads(archive.extractfile(files['core.cdx.json']).read().decode('utf-8'))
        web = json.loads(archive.extractfile(files['web.cdx.json']).read().decode('utf-8'))
        assert any(c.get('name') == 'github.com/lionsoul2014/ip2region/binding/golang' and c.get('version') == 'v0.0.0-20261028042204-6a276cc7c4f9' for c in core['components']), 'Missing pinned XDB dependency'
        assert core['bomFormat'] == web['bomFormat'] == 'CycloneDX'
        assert any(c.get('version') == expected_go for c in core['components']), 'Wrong compiler in binary inventory'
for line in (root / 'SHA256SUMS').read_text().splitlines():
    digest, name = line.split('  ')
    assert hashlib.sha256((root / name).read_bytes()).hexdigest() == digest, name
print('Four archives: paths, no metadata, required files, pinned compiler/core+web SBOM and checksums verified')
