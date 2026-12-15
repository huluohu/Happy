#!/usr/bin/env python3
"""Verify exact candidate artifacts; integrity never claims scan/native approval."""
import hashlib
import importlib.util
import json
import os
import pathlib
import re
import runpy
import stat
import sys
import tarfile
import tempfile
from contextlib import contextmanager

sys.dont_write_bytecode = True
import web_build_sbom

SPEC = importlib.util.spec_from_file_location('native_packages', pathlib.Path(__file__).with_name('native-packages.py'))
build = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(build)
require = build.require


def native_archive_digest(path):
    def identity(info):
        return (info.st_dev, info.st_ino, info.st_mode, info.st_size, info.st_mtime_ns, info.st_ctime_ns)

    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode), 'Native compressed archive must be regular')
        require(0 < before.st_size <= 1 << 30, 'Native compressed archive limit')
        digest = hashlib.sha256()
        remaining = before.st_size
        while remaining:
            chunk = os.read(fd, min(remaining, 1 << 20))
            require(chunk, 'Native compressed archive changed while hashing')
            digest.update(chunk)
            remaining -= len(chunk)
        require(identity(before) == identity(os.fstat(fd)) == identity(path.lstat()),
                'Native compressed archive changed while hashing')
        return digest.hexdigest()
    finally:
        os.close(fd)


def verify_checksums(packages, names, native_names=(), *, linux_only=False, amd64_only=False, arm64_only=False):
    entries = {}
    manifest = packages / build.checksum_name(linux_only, amd64_only=amd64_only, arm64_only=arm64_only)
    require(manifest.is_file() and not manifest.is_symlink(), 'Expected regular checksum manifest')
    for line in manifest.read_text().splitlines():
        parts = line.split('  ')
        require(len(parts) == 2 and bool(build.HASH.fullmatch(parts[0])), 'Invalid checksum line')
        checksum, name = parts
        require(name in names and name not in entries, 'Unexpected or duplicate checksum entry')
        entries[name] = checksum
    require(set(entries) == set(names), 'Missing checksum entry')
    for name in names:
        digest = native_archive_digest if name in native_names else build.digest
        require(digest(packages / name) == entries[name], 'Archive checksum differs: ' + name)
    return entries


@contextmanager
def checked_legacy_archive(path, candidate_checksum):
    def identity(s):
        return (s.st_dev, s.st_ino, s.st_mode, s.st_size, s.st_mtime_ns, s.st_ctime_ns)

    # Inspect the named type before reading, then retain one data descriptor
    # for compressed SHA and tar readback. Do not reopen the package by name.
    named = path.lstat()
    require(stat.S_ISREG(named.st_mode), 'Legacy compressed archive must be regular')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, 'rb') as contents:
        before = os.fstat(contents.fileno())
        require(identity(before) == identity(named),
                'Legacy archive changed before verification')
        require(0 < before.st_size <= 1 << 30, 'Legacy compressed archive limit')
        if candidate_checksum is not None:
            remaining = before.st_size
            h = hashlib.sha256()
            while remaining:
                data = contents.read(min(remaining, 1 << 20))
                require(data, 'Legacy archive changed while hashing')
                h.update(data)
                remaining -= len(data)
            require(identity(os.fstat(contents.fileno())) == identity(before) and
                    h.hexdigest() == candidate_checksum,
                    'Legacy archive checksum changed during verification')
            contents.seek(0)
        yield contents
        require(identity(before) == identity(os.fstat(contents.fileno())) == identity(path.lstat()),
                'Legacy archive changed during verification')


def verify_legacy(path, candidate_checksum=None):
    expected_go = 'go' + (build.ROOT / '.go-version').read_text().strip()
    prefix = path.name.removesuffix('.tar.gz') + '/'
    with checked_legacy_archive(path, candidate_checksum) as contents, tarfile.open(fileobj=contents) as archive:
        members = archive.getmembers()
        seen = set()
        files = {}
        for member in members:
            name = member.name
            require(name not in seen, 'Duplicate legacy archive member')
            seen.add(name)
            require(name == prefix[:-1] or name.startswith(prefix), 'Wrong legacy root path')
            require(not pathlib.PurePosixPath(name).is_absolute() and '..' not in pathlib.PurePosixPath(name).parts, 'Unsafe legacy archive path')
            require(not any(p.startswith('._') or p == '.DS_Store' for p in pathlib.PurePosixPath(name).parts), 'Archive metadata forbidden')
            require(member.isfile() or member.isdir(), 'Legacy archive special/link member')
            if member.isfile():
                files[name[len(prefix):]] = member
        for name in ['rollback.md', 'local-identity.md', 'password-policy.md']:
            require(name not in files and 'docs/' + name in files, 'Legacy relative documentation path changed')
        required = ['happy', 'README.md', 'THIRD_PARTY_NOTICES.md', 'docs/rollback.md', 'docs/local-identity.md', 'docs/password-policy.md', 'core.cdx.json', 'web.cdx.json',
                    'licenses/Vue-MIT.txt', 'licenses/ip2region-MIT.md', 'licenses/go-x-crypto-LICENSE.md', 'licenses/go-x-text-LICENSE.md', 'licenses/go-x-sys-LICENSE.md']
        require(all(name in files for name in required), 'Missing legacy payload')
        for name in ['core.cdx.json', 'web.cdx.json']:
            require(files[name].size <= 16 << 20, 'SBOM too large')
        core = json.load(archive.extractfile(files['core.cdx.json']))
        raw_web = archive.extractfile(files['web.cdx.json']).read()
        web = web_build_sbom.read_json(raw_web)
        require(core.get('bomFormat') == 'CycloneDX', 'Expected core CycloneDX SBOM')
        web_build_sbom.validate(web, (build.ROOT / 'web/package-lock.json').read_bytes())
        require(raw_web == web_build_sbom.render(web).encode(), 'Noncanonical frontend build SBOM')
        require(any(c.get('name') == 'github.com/lionsoul2014/ip2region/binding/golang' and c.get('version') == 'v0.0.0-20261028042204-6a276cc7c4f9' for c in core['components']), 'Missing pinned XDB dependency')
        require(any(c.get('version') == expected_go for c in core['components']), 'Wrong compiler in product SBOM')
        hashes = {}
        for name, member in files.items():
            h = hashlib.sha256()
            with archive.extractfile(member) as f:
                for chunk in iter(lambda: f.read(1 << 20), b''):
                    h.update(chunk)
            hashes[name] = h.hexdigest()
        for name in build.OPERATOR_GUIDES:
            require(name in hashes, 'Missing operator guide: ' + name)
            require(hashes[name] == build.digest(build.ROOT / name), 'Stale operator guide: ' + name)
        if path.name.endswith(('-linux-amd64.tar.gz', '-linux-arm64.tar.gz')):
            # Equal file hashes do not preserve permission to run ./happy.
            # Linux selects the owner's bits even if group or other has x.
            require(files['happy'].mode & stat.S_IXUSR,
                    'Linux portable executable lacks owner execute permission')
            name = build.MCP_CHECKER
            raw = build.tracked_mcp_checker()
            require(name in files and files[name].mode == 0o644 and files[name].size == len(raw)
                    and not files[name].issparse() and hashes[name] == hashlib.sha256(raw).hexdigest(),
                    'Missing or stale Linux MCP checker')
            name = 'scripts/' + build.STORAGE_CHECKER
            layout = build.tracked_linux_checker(build.STORAGE_CHECKER, 'HEAD')
            require(name in files and files[name].mode == 0o644 and files[name].size == len(layout)
                    and not files[name].issparse() and hashes[name] == hashlib.sha256(layout).hexdigest(),
                    'Missing or stale Linux storage checker')
            name = 'scripts/' + build.LEAF_CHECKER
            leaf = build.tracked_linux_checker(build.LEAF_CHECKER, 'HEAD')
            require(name in files and files[name].mode == 0o644 and files[name].size == len(leaf)
                    and not files[name].issparse() and hashes[name] == hashlib.sha256(leaf).hexdigest(),
                    'Missing or stale Linux ACME public leaf checker')
            name = 'scripts/' + build.POLICY_IMPORTER
            policy = build.tracked_linux_checker(build.POLICY_IMPORTER, 'HEAD')
            require(name in files and files[name].mode == 0o644 and files[name].size == len(policy)
                    and not files[name].issparse() and hashes[name] == hashlib.sha256(policy).hexdigest(),
                    'Missing or stale Linux policy importer')
        else:
            require('scripts/' + build.POLICY_IMPORTER not in files, 'Unexpected Linux policy importer')
            require(build.MCP_CHECKER not in files, 'Unexpected Linux MCP checker')
            require('scripts/' + build.STORAGE_CHECKER not in files, 'Unexpected Linux storage checker')
            require('scripts/' + build.LEAF_CHECKER not in files, 'Unexpected Linux ACME public leaf checker')
        return hashes


def verify_native_unit_readback(archive, members, records, expected_inventory):
    # The inventory already pins the template to the exact Git source. Also
    # inspect the real member and manifest row in the strictly rebuilt copy.
    name = 'happy.service.in'
    rows = [row for row in expected_inventory['payloadFiles'] if row['path'] == name]
    found = [member for member in members if member.name == name]
    require(len(rows) == len(found) == 1 and name in records, 'Native unit template member missing')
    row, member = rows[0], found[0]
    expected = {key: row[key] for key in ('path', 'sha256', 'size', 'mode')}
    require(member.isfile() and not member.issparse() and 0 < expected['size'] <= 16 << 10 and
            records[name] == expected and member.mode == expected['mode'] and member.size == expected['size'] and
            hashlib.sha256(archive.extractfile(member).read(member.size + 1)).hexdigest() == expected['sha256'],
            'Native unit template bytes or metadata differ')


def verify_native(root, version, arch, source, legacy_hashes, candidate_checksum=None, *, handoff=False, web_pins=None):
    packages = root / 'bin/packages'
    path = packages / ('happy-native-' + version + '-linux-' + arch + '.tar.gz')
    inventory_path = build.evidence_dir(root, version) / (arch + '-inventory.json')
    actual_inventory = build.closed_json(inventory_path)
    expected_inventory = build.inventory(root, version, arch, source)
    require(isinstance(actual_inventory, dict) and isinstance(actual_inventory.get('payloadFiles'), list) and
            all(isinstance(row, dict) and isinstance(row.get('path'), str) for row in actual_inventory['payloadFiles']),
            'Invalid native inventory payload')
    def runtime_members(inventory):
        return {row['path']: row for row in inventory['payloadFiles'] if row['path'].startswith(build.RUNTIME_NOTICE_PREFIX)}
    runtime = runtime_members(expected_inventory)
    require(runtime and runtime_members(actual_inventory) == runtime, 'Native runtime notice inventory missing or stale')
    require(actual_inventory == expected_inventory, 'Native inventory source/binary/payload/evidence differs')
    if web_pins is not None:
        web_pins.add(build.product_web_pin(root, version, arch, expected_inventory['product']))
        require(len(web_pins) == 1, 'Native product web input evidence differs')
    require(actual_inventory['predecessors'] == [] and actual_inventory['compatibilityFiles'] == [], 'Actual Linux compatibility is unavailable; relation must be empty')
    # Rebuild only the archive from its exact existing binaries. The CLI performs
    # strict inventory/ELF/manifest/evidence validation plus strict output readback.
    # Equality to the bounded strict result precedes all Python tar parsing.
    # Inspect that private rebuilt copy, never reopen the candidate as a tar.
    with tempfile.TemporaryDirectory(prefix='native-reverify-') as temporary:
        rebuilt = pathlib.Path(temporary) / 'bundle.tar.gz'
        if handoff:
            build.build_bundle(inventory_path, source, rebuilt, quiet_stdout=True)
        else:
            build.build_bundle(inventory_path, source, rebuilt)
        candidate_digest = native_archive_digest(path)
        require(candidate_checksum is None or candidate_digest == candidate_checksum,
                'Native archive checksum changed during verification')
        require(native_archive_digest(rebuilt) == candidate_digest,
                'Native bundle is not deterministic from its exact verified inventory')
        with tarfile.open(rebuilt) as archive:
            members = archive.getmembers()
            require(len(members) <= 4096 and all(m.isfile() for m in members), 'Native member budget/type')
            require([m.name for m in members] == sorted(set(m.name for m in members)), 'Native output must be canonical sorted unique members')
            manifests = [m for m in members if m.name == 'manifest.json']
            require(len(manifests) == 1 and manifests[0].size <= 256 << 10, 'Native manifest bounds')
            raw = archive.extractfile(manifests[0]).read()
            manifest = json.loads(raw)
            require(manifest['sourceCommit'] == source['sourceCommit'] and manifest['sourceTree'] == source['sourceTree'], 'Native manifest source differs')
            require(manifest['releaseId'] == 'candidate-' + source['sourceCommit'] and manifest['releaseSequence'] == 1, 'Native local candidate identity differs')
            require(manifest['upgradeFrom'] == [], 'Unproven release upgrade relation')
            records = {entry['path']: entry for entry in manifest['files']}
            require(sum(entry['path'] == 'happy.service.in' for entry in manifest['files']) <= 1,
                    'Native unit template manifest row duplicated')
            verify_native_unit_readback(archive, members, records, expected_inventory)
            name = build.MCP_CHECKER
            checker_bytes = build.tracked_mcp_checker(source['sourceCommit'])
            checker = [member for member in members if member.name == name]
            expected = dict(path=name, mode=0o644, size=len(checker_bytes), sha256=hashlib.sha256(checker_bytes).hexdigest())
            require(len(checker) == 1 and not checker[0].issparse() and checker[0].mode == expected['mode']
                    and checker[0].size == len(checker_bytes) and records.get(name) == expected
                    and sum(entry['path'] == name for entry in manifest['files']) == 1
                    and archive.extractfile(checker[0]).read(len(checker_bytes) + 1) == checker_bytes,
                    'Native MCP checker differs from exact source commit')
            notices = {name: {k: entry[k] for k in ('path', 'sha256', 'size', 'mode')} for name, entry in runtime.items()}
            found = {m.name: m for m in members if m.name.startswith(build.RUNTIME_NOTICE_PREFIX)}
            indexed = {name: record for name, record in records.items() if name.startswith(build.RUNTIME_NOTICE_PREFIX)}
            require(notices and notices.keys() == found.keys() == indexed.keys(), 'Native runtime notice member set differs')
            for name, expected in notices.items():
                item = found[name]
                require(indexed[name] == expected and item.size == expected['size'] and item.mode == expected['mode'] and
                        hashlib.sha256(archive.extractfile(item).read(item.size + 1)).hexdigest() == expected['sha256'],
                        'Native runtime notice bytes or metadata differ: ' + name)
            help_paths = set(build.NATIVE_OFFLINE_HELP)
            help_rows = {row['path']: row for row in expected_inventory['payloadFiles'] if row['path'] in help_paths}
            help_members = {m.name: m for m in members if m.name in help_paths}
            require(help_paths == help_rows.keys() == help_members.keys() and help_paths <= records.keys(),
                    'Native offline help member missing')
            for name, row in help_rows.items():
                item = help_members[name]
                require(not item.issparse() and sum(entry['path'] == name for entry in manifest['files']) == 1
                        and records[name] == {k: row[k] for k in ('path', 'sha256', 'size', 'mode')} and
                        item.size == row['size'] and item.mode == row['mode'] and
                        hashlib.sha256(archive.extractfile(item).read(item.size + 1)).hexdigest() == row['sha256'],
                        'Native offline help bytes or metadata differ: ' + name)
            require(records['happy']['sha256'] == legacy_hashes['happy'] == actual_inventory['product']['sha256'], 'Native product differs from exact legacy binary')
            for name, checksum in legacy_hashes.items():
                require(name in records and records[name]['sha256'] == checksum, 'Native payload differs from legacy payload: ' + name)
        if handoff:
            # Use the independently checked build record, not the helper hash
            # declared by the archive. Apply the receiving tool's own limits
            # to the exact strictly rebuilt bytes without publishing a file.
            pin = expected_inventory['helper']['sha256']
            receiver = runpy.run_path(str(pathlib.Path(__file__).with_name('receive-native-helper.py')))
            with rebuilt.open('rb') as stream:
                receiver['read_helper'](stream, arch, candidate_digest, pin)
            return dict(arch=arch, bundle=path.name, bundleSHA256=candidate_digest, helperSHA256=pin)
    return hashlib.sha256(raw).hexdigest()


def main():
    args = sys.argv[1:]
    handoff = args[:1] == ['--native-handoff']
    if handoff:
        require(len(args) == 3 and args[1] in ('--desktop', '--linux-only', '--linux-amd64', '--linux-arm64'),
                'Expected --native-handoff (--desktop | --linux-only | --linux-amd64 | --linux-arm64) VERSION')
        # A desktop producer retains the original six-file SHA256SUMS.
        # Validate all entries, still emit only the two native Linux records.
        args = args[2:] if args[1] == '--desktop' else args[1:]
    version, mode = build.package_selection(args)
    rows = []
    root = pathlib.Path.cwd()
    legacy, native = build.archive_names(version, **mode)
    packages = root / 'bin/packages'
    single = 'arm64' if mode.get('arm64_only') else 'amd64' if mode['amd64_only'] else None
    expected = f'one Linux {single} archive and native bundle' if single else (
        ('two Linux' if mode['linux_only'] else 'four') + ' legacy archives and two native bundles')
    require(all((packages / name).is_file() and not (packages / name).is_symlink() for name in legacy + native),
            f'Expected {expected}')
    checksums = verify_checksums(packages, legacy + native, native, **mode)
    source = build.source_identity(root)
    web_pins = set()
    for name in legacy:
        hashes = verify_legacy(packages / name, checksums[name])
        if name.endswith('-linux-amd64.tar.gz') or name.endswith('-linux-arm64.tar.gz'):
            arch = 'amd64' if name.endswith('-amd64.tar.gz') else 'arm64'
            native_name = 'happy-native-' + version + '-linux-' + arch + '.tar.gz'
            if handoff:
                rows.append(verify_native(root, version, arch, source, hashes, checksums[native_name], handoff=True, web_pins=web_pins))
            else:
                verify_native(root, version, arch, source, hashes, checksums[native_name], web_pins=web_pins)
    if handoff:
        require([row['bundle'] for row in rows] == native and
                all(native_archive_digest(packages / row['bundle']) == row['bundleSHA256'] for row in rows),
                'Native archives changed before handoff')
    require(build.source_identity(root) == source, 'Source changed during package verification')
    if handoff:
        print(json.dumps(dict(format='happy-native-review-v1', approved=False, sourceCommit=source['sourceCommit'],
                              sourceTree=source['sourceTree'], artifacts=rows), sort_keys=True))
        return
    scope = f'One Linux {single} legacy layout plus one native bundle' if single else (
        ('Two Linux legacy layouts' if mode['linux_only'] else 'Four unchanged legacy layouts') + ' plus two native bundles')
    print(f'{scope}: exact current checksums, inventory/build evidence, shared product bytes and deterministic strict bundles verified. Native lifecycle NOT RUN.')


if __name__ == '__main__':
    try:
        main()
    except (ValueError, OSError, KeyError, TypeError, AttributeError, tarfile.TarError) as error:
        raise SystemExit(str(error))
