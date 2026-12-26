#!/usr/bin/env python3
"""Task6 build-contract fixtures, never product or native runtime qualification."""
import copy
import hashlib
import importlib.util
import os
import shutil
import io
import json
import pathlib
import posixpath
import re
import subprocess
import sys
import tarfile
import tempfile
import unittest
from contextlib import contextmanager
from unittest.mock import patch
from urllib.parse import quote

REPO = pathlib.Path(__file__).resolve().parent.parent
VERSION = 'candidate.test-1'
GO_VERSION = (REPO / '.go-version').read_text().strip()
LEGACY = ['happy-' + VERSION + '-' + os + '-' + arch + '.tar.gz' for os, arch in [('linux','amd64'),('linux','arm64'),('darwin','amd64'),('darwin','arm64')]]


OPERATOR_GUIDES = ('docs/native-operator-guide.md', 'docs/mcp/external-management.md',
                   'docs/webdav/native-files-source.md', 'docs/acme/native-renewal-preflight.md',
                   'docs/smb-local-serve.md', 'docs/ftp-management.md', 'docs/acme/native-resumed-controller.md', 'docs/grpc-operator.md', 'docs/onedrive-personal-readonly.md', 'docs/onedrive-personal-create-only.md', 'docs/cloud-storage/onedrive-one-way-fill.md', 'docs/cloud-storage/provider-scope.md',
                   'docs/cloud-storage/baidu-native-profile.md', 'docs/cloud-storage/baidu-directory-oauth.md',
                   'docs/cloud-storage/baidu-directory-compare.md', 'docs/cloud-storage/baidu-manual-upload.md',
                   'docs/cloud-storage/baidu-one-way-fill.md', 'docs/cloud-storage/baidu-two-way-fill.md', 'docs/cloud-storage/baidu-scheduled-import.md',
                   'docs/cloud-storage/alipan-native-read.md', 'docs/cloud-storage/alipan-native-write.md',
                   'docs/cloud-storage/alipan-official-qualification.md')


def make_legacy(root, web=None, guide_replacement=None, layout_mode=0o644, *, happy_mode=0o755, leaf_mode=0o644, policy_mode=0o644):
    packages = root / 'bin/packages'
    packages.mkdir(parents=True)
    (root / '.go-version').write_text(GO_VERSION + '\n')
    core = {'bomFormat':'CycloneDX','components':[{'name':'go','version':'go' + GO_VERSION},{'name':'github.com/lionsoul2014/ip2region/binding/golang','version':'v0.0.0-20261028042204-6a276cc7c4f9'}]}
    if web is None:
        web = sbom.render(sbom.normalized(fixture_bom(REPO / "web"), (REPO / "web/package-lock.json").read_bytes())).encode()
    for archive_name in LEGACY:
        prefix = archive_name.removesuffix('.tar.gz')
        members = {'happy':b'compile fixture only','README.md':b'readme','THIRD_PARTY_NOTICES.md':b'notices','core.cdx.json':json.dumps(core).encode(),'web.cdx.json':web}
        members.update({'docs/'+name:b'doc' for name in ['rollback.md','local-identity.md','password-policy.md']})
        if archive_name.endswith(('-linux-amd64.tar.gz', '-linux-arm64.tar.gz')):
            members['happy-mcp-read-check.py'] = (REPO / 'scripts/happy-mcp-read-check.py').read_bytes()
            if policy_mode is not None:
                members['scripts/import-linux-first-policy.py'] = (REPO / 'scripts/import-linux-first-policy.py').read_bytes()
            if leaf_mode is not None:
                members['scripts/acme-public-leaf.py'] = (REPO / 'scripts/acme-public-leaf.py').read_bytes()
            if layout_mode is not None:
                members['scripts/check-native-storage-layout.py'] = (REPO / 'scripts/check-native-storage-layout.py').read_bytes()
        for name in OPERATOR_GUIDES:
            if guide_replacement is not False:
                members[name] = ((REPO / name).read_bytes() if not guide_replacement
                                 or name != guide_replacement[0] else guide_replacement[1])
        members.update({'licenses/'+name:b'license' for name in ['Vue-MIT.txt','ip2region-MIT.md','go-x-crypto-LICENSE.md','go-x-text-LICENSE.md','go-x-sys-LICENSE.md']})
        with tarfile.open(packages/archive_name,'w:gz') as archive:
            for name,data in members.items():
                member=tarfile.TarInfo(prefix+'/'+name);member.size=len(data);member.mode=happy_mode if name=='happy' else 0o644
                if name == 'scripts/check-native-storage-layout.py':
                    member.mode = layout_mode
                if name == 'scripts/acme-public-leaf.py':
                    member.mode = leaf_mode
                if name == 'scripts/import-linux-first-policy.py':
                    member.mode = policy_mode
                archive.addfile(member,io.BytesIO(data))
    (packages/'SHA256SUMS').write_text(''.join(hashlib.sha256((packages/name).read_bytes()).hexdigest()+'  '+name+'\n' for name in LEGACY))
    return packages


class LegacyArchiveIdentity(unittest.TestCase):
    def test_linux_portable_requires_owner_executable_after_unpacking(self):
        expected = hashlib.sha256(b'compile fixture only').hexdigest()
        for mode in (0o755, 0o700, 0o644, 0o655):
            with self.subTest(mode=oct(mode)), tempfile.TemporaryDirectory() as tmp:
                packages = make_legacy(pathlib.Path(tmp), happy_mode=mode)
                for name in LEGACY:
                    path = packages / name
                    approved = hashlib.sha256(path.read_bytes()).hexdigest()
                    with self.subTest(archive=name):
                        if '-linux-' in name and mode in (0o644, 0o655):
                            with self.assertRaisesRegex(ValueError, 'Linux portable executable'):
                                verify.verify_legacy(path, approved)
                        else:
                            self.assertEqual(verify.verify_legacy(path, approved)['happy'], expected)

    def test_reviewed_legacy_bytes_are_bound_to_the_parser(self):
        with tempfile.TemporaryDirectory() as tmp:
            packages = make_legacy(pathlib.Path(tmp))
            path = packages / LEGACY[0]
            approved = hashlib.sha256(path.read_bytes()).hexdigest()
            self.assertIn("happy", verify.verify_legacy(path, approved))
            with patch.object(verify.tarfile, "open", side_effect=AssertionError("tar parsed before SHA")):
                with self.assertRaisesRegex(ValueError, "Legacy archive checksum changed"):
                    verify.verify_legacy(path, "0" * 64)

    def test_readback_refuses_same_bytes_replaced_on_disk(self):
        with tempfile.TemporaryDirectory() as tmp:
            packages = make_legacy(pathlib.Path(tmp))
            path = packages / LEGACY[0]
            replacement = path.with_name("benign-local-copy")
            shutil.copyfile(path, replacement)
            open_tar = tarfile.open

            def replace_during_readback(*args, **kwargs):
                os.replace(replacement, path)
                return open_tar(*args, **kwargs)

            with patch.object(verify.tarfile, "open", side_effect=replace_during_readback):
                with self.assertRaisesRegex(ValueError, "Legacy archive changed during verification"):
                    verify.verify_legacy(path)


def frontend_entry_fixture(root):
    dist = root / 'web/dist'
    (dist / 'assets').mkdir(parents=True)
    (dist / 'index.html').write_text(
        '<script crossorigin type="module" src="/assets/app.js"></script>'
        '<link href="/assets/shared.js" rel="modulepreload">'
        '<link href="/assets/theme.css" rel="stylesheet"><div id="app"></div>')
    for asset in ('app.js', 'shared.js', 'theme.css'):
        (dist / 'assets' / asset).write_bytes(b'fixture')
    console = root / 'console/dist'
    (console / 'assets').mkdir(parents=True)
    (console / 'index.html').write_text(
        '<script crossorigin type="module" src="/app/assets/app.js"></script>'
        '<link href="/app/assets/theme.css" rel="stylesheet"><div id="app"></div>')
    for asset in ('app.js', 'theme.css'):
        (console / 'assets' / asset).write_bytes(b'console fixture')
    return dist


class ProductEntryAssets(unittest.TestCase):
    def setUp(self):
        root = pathlib.Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.dist = frontend_entry_fixture(root)
        self.enterContext(patch.object(build, 'ROOT', root))
        self.source = dict(sourceCommit='a'*40, sourceTree='b'*40, sourceDateEpoch=1)
        self.enterContext(patch.object(build, 'source_identity', return_value=self.source))
        self.enterContext(patch.object(build, 'build_metadata', return_value=('test', {})))
        self.enterContext(patch.dict(os.environ, {'GOFLAGS': ''}))
        self.compiler = self.enterContext(patch.object(build.subprocess, 'run'))

    def product(self, arch):
        # Same product operation and path as package.sh --linux-only.
        path = build.ROOT / f'bin/packages/happy-{VERSION}-linux-{arch}/happy'
        with patch.object(sys, 'argv', ['native-packages.py', 'product', VERSION, str(path), 'linux', arch]):
            build.main()

    def test_absent_or_partial_dist_stops_before_go(self):
        for member in ('index.html', 'assets/app.js', 'assets/shared.js', 'assets/theme.css'):
            file = self.dist / member
            saved = file.read_bytes()
            file.unlink()
            for arch in ('amd64', 'arm64'):
                with self.subTest(member=member, arch=arch), self.assertRaises(ValueError):
                    self.product(arch)
            file.write_bytes(saved)
        self.compiler.assert_not_called()

    def test_unbuilt_or_unembeddable_entry_is_not_a_bundle(self):
        entry = self.dist / 'index.html'
        template = entry.read_text()
        (self.dist / 'assets/_hidden.js').write_bytes(b'not embedded')
        (self.dist / 'assets/alias.js').symlink_to('app.js')
        (self.dist / 'assets/empty.js').touch()
        for path in ('/src/main.ts', '/assets/_hidden.js', '/assets/alias.js',
                     '/assets/empty.js', '/assets/../assets/app.js'):
            entry.write_text(template.replace('/assets/app.js', path))
            with self.subTest(path=path), self.assertRaises(ValueError):
                self.product('amd64')
        self.compiler.assert_not_called()

    def test_deferred_asset_drift_before_and_between_product_compiles(self):
        extra = self.dist / 'other' / 'lazy.json'
        extra.parent.mkdir()
        extra.write_bytes(b'first')

        def compile_fixture(argv, **options):
            built = pathlib.Path(argv[argv.index('-o') + 1])
            built.parent.mkdir(parents=True, exist_ok=True)
            built.write_bytes(b'fixture only')

        def drift(argv, **options):
            compile_fixture(argv, **options)
            extra.write_bytes(b'later')

        self.compiler.side_effect = drift
        with self.assertRaisesRegex(ValueError, 'entry assets changed'):
            self.product('amd64')
        self.assertFalse(build.record_path(build.ROOT, VERSION, 'amd64', 'product').exists())
        self.compiler.side_effect = compile_fixture
        self.product('amd64')
        hashes = {p.relative_to(self.dist).as_posix(): build.digest(p)
                  for p in self.dist.rglob('*') if p.is_file()}
        expected = hashlib.sha256(json.dumps(hashes, sort_keys=True).encode()).hexdigest()
        record = build.closed_json(build.record_path(build.ROOT, VERSION, 'amd64', 'product'))
        self.assertEqual(record['format'], 'happy-native-build-verification-v2')
        self.assertEqual(record['webDistSHA256'], expected)
        (extra.parent / '_ignored').write_bytes(b'not in go:embed dist')
        self.assertEqual(build.web_entry_snapshot(build.ROOT), expected)
        extra.write_bytes(b'other')
        self.product('arm64')
        self.compiler.reset_mock()
        with self.assertRaisesRegex(ValueError, 'web input'):
            build.native_bundles(VERSION)
        self.compiler.assert_not_called()
        for matching in (False, True):
            if matching:
                extra.write_bytes(b'later')
                self.product('arm64')
            pins = ','.join(build.digest(build.record_path(build.ROOT, VERSION, a, 'product'))
                            for a in ('amd64', 'arm64'))
            for supplied in (None, pins):
                products = build.OpenWrtProducts(build.ROOT, VERSION, self.source, supplied)
                products.product('amd64')
                if matching:
                    products.product('arm64')
                else:
                    with self.assertRaisesRegex(ValueError, 'web input'):
                        products.product('arm64')

    def test_entry_change_blocks_record_and_helper_needs_no_web(self):
        def compile_fixture(argv, **options):
            built = pathlib.Path(argv[argv.index('-o') + 1])
            built.parent.mkdir(parents=True, exist_ok=True)
            built.write_bytes(b'fixture only')
        self.compiler.side_effect = compile_fixture
        for arch in ('amd64', 'arm64'):
            self.product(arch)
            record = build.record_path(build.ROOT, VERSION, arch, 'product')
            self.assertTrue(record.exists())
            record.unlink()
        def changed(argv, **options):
            compile_fixture(argv, **options)
            (self.dist / 'assets/theme.css').write_bytes(b'new bytes')
        self.compiler.side_effect = changed
        with self.assertRaisesRegex(ValueError, 'entry assets changed'):
            self.product('arm64')
        self.assertFalse(record.exists())
        self.compiler.side_effect = compile_fixture
        shutil.rmtree(self.dist)
        build.build_program(build.ROOT / 'helper', 'linux', 'amd64', 'helper', VERSION)
        helper = build.closed_json(build.record_path(build.ROOT, VERSION, 'amd64', 'helper'))
        self.assertEqual(helper['format'], 'happy-native-build-verification-v1')
        self.assertNotIn('webDistSHA256', helper)


class ConsoleEntryAssets(unittest.TestCase):
    def setUp(self):
        root = pathlib.Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.dist = frontend_entry_fixture(root)
        self.console = root / 'console/dist'
        self.enterContext(patch.object(build, 'ROOT', root))
        self.source = dict(sourceCommit='a'*40, sourceTree='b'*40, sourceDateEpoch=1)
        self.enterContext(patch.object(build, 'source_identity', return_value=self.source))
        self.enterContext(patch.object(build, 'build_metadata', return_value=('test', {})))
        self.enterContext(patch.dict(os.environ, {'GOFLAGS': ''}))
        self.compiler = self.enterContext(patch.object(build.subprocess, 'run'))

    def product(self, arch):
        path = build.ROOT / f'bin/packages/happy-{VERSION}-linux-{arch}/happy'
        with patch.object(sys, 'argv', ['native-packages.py', 'product', VERSION, str(path), 'linux', arch]):
            build.main()

    def test_underscore_files_are_embedded_by_all_dist(self):
        # The console embed is all:dist, so underscore names are embedded
        # here — the snapshot must move when one of them changes.
        (self.console / 'assets/_hidden.js').write_bytes(b'embedded by all:dist')
        digest = build.console_entry_snapshot(build.ROOT)
        (self.console / 'assets/_hidden.js').write_bytes(b'different')
        self.assertNotEqual(build.console_entry_snapshot(build.ROOT), digest)

    def test_missing_console_dist_stops_before_go(self):
        shutil.rmtree(self.console)
        with self.assertRaisesRegex(ValueError, 'console/dist'):
            build.console_entry_snapshot(build.ROOT)
        self.compiler.assert_not_called()

    def test_wrong_base_is_refused(self):
        # The console's Vite base is /app/; an entry outside it must be
        # refused — same discipline as the web entry's asset check.
        entry = self.console / 'index.html'
        saved = entry.read_text()
        entry.write_text(saved.replace('/app/assets/app.js', '/assets/app.js'))
        with self.assertRaises(ValueError):
            build.console_entry_snapshot(build.ROOT)
        entry.write_text(saved)

    def test_console_record_carries_the_embed_digest(self):
        def compile_fixture(argv, **options):
            built = pathlib.Path(argv[argv.index('-o') + 1])
            built.parent.mkdir(parents=True, exist_ok=True)
            built.write_bytes(b'fixture only')
        self.compiler.side_effect = compile_fixture
        self.product('amd64')
        record = build.closed_json(build.console_record_path(build.ROOT, VERSION, 'amd64'))
        self.assertEqual(record['format'], 'happy-console-build-verification-v1')
        self.assertEqual(record['kind'], 'console')
        self.assertEqual(record['consoleDistSHA256'], build.console_entry_snapshot(build.ROOT))
        self.assertEqual(build.console_build_pin(build.ROOT, VERSION, 'amd64'),
                         record['consoleDistSHA256'])


class PackageContractTests(unittest.TestCase):
    def test_four_legacy_alone_cannot_claim_native_integration(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=pathlib.Path(temporary);make_legacy(root)
            result=subprocess.run([sys.executable,str(REPO/'scripts/verify-packages.py'),VERSION],cwd=root,capture_output=True,text=True)
            self.assertNotEqual(result.returncode,0,'Four legacy packages incorrectly accepted without two required native bundles')

    def test_build_metadata_refuses_final_link_and_special_file(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            regular = root / 'evidence.json'
            regular.write_text('{"held":true}')
            self.assertEqual(build.closed_json(regular), {"held": True})
            alias = root / 'linked.json'
            alias.symlink_to(regular)
            with self.assertRaises((OSError, ValueError)):
                build.closed_json(alias)
            pipe = root / 'fifo.json'
            os.mkfifo(pipe)
            with self.assertRaisesRegex(ValueError, 'regular'):
                build.closed_json(pipe)

    def test_build_metadata_refuses_unsupported_host_before_open(self):
        path = pathlib.Path('/not-a-package')
        with patch.object(build.os, 'name', 'nt'), patch.object(build.os, 'open') as opener:
            with self.assertRaisesRegex(ValueError, 'POSIX'):
                build.closed_json(path)
            opener.assert_not_called()

    def test_build_metadata_bounded_and_reobserved(self):
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / 'metadata.json'
            with path.open('wb') as f:
                f.truncate((16 << 20) + 1)
            with self.assertRaisesRegex(ValueError, 'bounded'):
                build.closed_json(path)
            path.write_text('{"status":"ok"}')
            real_fdopen = os.fdopen

            class ChangedAfterRead:
                def __init__(self, *args, **kwargs):
                    self.file = real_fdopen(*args, **kwargs)
                def __enter__(self):
                    return self
                def __exit__(self, *args):
                    self.file.close()
                def fileno(self):
                    return self.file.fileno()
                def read(self, count):
                    result = self.file.read(count)
                    now = path.stat()
                    os.utime(path, ns=(now.st_atime_ns, now.st_mtime_ns - 1_000_000_000))
                    return result

            with patch.object(build.os, 'fdopen', ChangedAfterRead):
                with self.assertRaisesRegex(ValueError, 'changed during read'):
                    build.closed_json(path)

    def test_native_pair_waits_for_both_then_retries_same_version(self):
        for failure in ("helper", "bundle", "source", "changed-first", "occupied"):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as directory:
                root = pathlib.Path(directory)
                packages = root / "bin/packages"
                build.evidence_dir(root, VERSION).mkdir(parents=True)
                first, second = (packages / name for name in build.archive_names(VERSION)[1])
                source = {"sourceCommit": "1" * 40}
                retry = False
                made = []

                def compile_helper(_path, _system, arch, *_):
                    if not retry and failure == "helper" and arch == "arm64":
                        raise ValueError("helper failed")

                def assemble(path, _source, output):
                    made.append(output)
                    if not retry and len(made) == 2:
                        if failure == "bundle":
                            raise ValueError("archive failed")
                        if failure == "changed-first":
                            made[0].write_bytes(b"changed")
                        if failure == "occupied":
                            second.write_bytes(b"not ours")
                    output.write_bytes(path.read_bytes())

                def identity():
                    return {} if not retry and failure == "source" and len(made) == 2 else source

                with (patch.object(build, "ROOT", root), patch.object(build, "source_identity", identity),
                      patch.object(build, "build_program", compile_helper), patch.object(build, "verified_program", return_value={}),
                      patch.object(build, "product_web_pin", return_value=None),
                      patch.object(build, "inventory", lambda _r, _v, arch, _s: {"arch": arch, "product": {}}),
                      patch.object(build, "build_bundle", assemble)):
                    with self.assertRaises(ValueError):
                        build.native_bundles(VERSION)
                    self.assertFalse(first.exists())
                    if failure == "occupied":
                        self.assertEqual(second.read_bytes(), b"not ours")
                        continue
                    self.assertFalse(second.exists())
                    retry = True
                    made.clear()
                    build.native_bundles(VERSION)
                    for archive, arch in ((first, "amd64"), (second, "arm64")):
                        self.assertEqual(archive.read_bytes(), build.json_bytes({"arch": arch, "product": {}}))

    def test_native_complete_requires_exact_rebuild_and_preserves_first_archive(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            packages = root / "bin/packages"
            records = build.evidence_dir(root, VERSION)
            records.mkdir(parents=True)
            first, second = (packages / name for name in build.archive_names(VERSION)[1])
            source = {"sourceCommit": "1" * 40}
            publish = build.publish_native_bundle

            def interrupted(ready, destination):
                if destination == second:
                    raise OSError("second publication interrupted")
                publish(ready, destination)

            def assemble(path, _source, output):
                output.write_bytes(path.read_bytes())

            with (patch.object(build, "ROOT", root), patch.object(build, "source_identity", return_value=source),
                  patch.object(build, "verified_program", return_value={}), patch.object(build, "build_program") as compile_helper,
                  patch.object(build, "product_web_pin", return_value=None),
                  patch.object(build, "inventory", lambda _r, _v, arch, _s: {"arch": arch, "product": {}}),
                  patch.object(build, "build_bundle", assemble)):
                with patch.object(build, "publish_native_bundle", interrupted), self.assertRaises(OSError):
                    build.native_bundles(VERSION)
                compile_helper.reset_mock()
                saved = first.stat()
                pin = build.digest(first)
                snapshot = {p: (p.stat().st_ino, p.read_bytes()) for p in records.iterdir()}
                args = ["native-packages.py", "native-complete", VERSION, "--amd64-sha256", pin]
                with self.assertRaises(ValueError):
                    build.native_bundles(VERSION)
                for wrong in (args[:-2], args[:-1] + ["0" * 64], args + ["extra"]):
                    with patch.object(sys, "argv", wrong), self.assertRaises(ValueError):
                        build.main()
                with patch.object(sys, "argv", args):
                    def different(path, _source, output):
                        assemble(path, _source, output)
                        if output.name == first.name:
                            output.write_bytes(b"same source, different build")

                    with patch.object(build, "build_bundle", different), self.assertRaises(ValueError):
                        build.main()
                    self.assertFalse(second.exists())
                    build.main()
                    self.assertEqual(second.read_bytes(), build.json_bytes({"arch": "arm64", "product": {}}))
                    with self.assertRaises(ValueError):
                        build.main()
                self.assertTrue(os.path.samestat(first.stat(), saved))
                self.assertEqual(build.digest(first), pin)
                self.assertEqual(snapshot, {p: (p.stat().st_ino, p.read_bytes()) for p in records.iterdir()})
                compile_helper.assert_not_called()

    def test_native_archive_publication_no_replace(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            staged, result = root / 'staged.tar.gz', root / 'output.tar.gz'
            staged.write_bytes(b'qualified fixture')
            result.write_bytes(b'previous verified artifact')
            with self.assertRaisesRegex(ValueError, 'occupied'):
                build.publish_native_bundle(staged, result)
            self.assertEqual(result.read_bytes(), b'previous verified artifact')
            result.unlink()
            result.symlink_to(root / 'missing')
            with self.assertRaisesRegex(ValueError, 'occupied'):
                build.publish_native_bundle(staged, result)
            self.assertTrue(result.is_symlink())
            result.unlink()
            real_link = os.link
            def another_writer(src, dst, **options):
                dst.write_bytes(b'first concurrent candidate')
                return real_link(src, dst, **options)
            with patch.object(build.os, 'link', side_effect=another_writer):
                with self.assertRaisesRegex(ValueError, 'occupied'):
                    build.publish_native_bundle(staged, result)
            self.assertEqual(result.read_bytes(), b'first concurrent candidate')
            result.unlink()
            build.publish_native_bundle(staged, result)
            self.assertEqual(result.read_bytes(), b'qualified fixture')

    def test_native_build_provenance_requires_exact_stamps_and_role(self):
        source = {'sourceCommit': 'a' * 40}
        clean = {'vcs': 'git', 'vcs.modified': 'false', 'vcs.revision': 'a' * 40}
        product = 'happy.local/happy/cmd/happy'
        helper = 'happy.local/happy/packaging/native/linux-systemd/cmd/happy-native'
        build.verify_go_provenance(clean, [product], source, 'product')
        build.verify_go_provenance(clean, [helper], source, 'helper')
        for missing in clean:
            with self.subTest(missing=missing), self.assertRaisesRegex(ValueError, 'provenance'):
                build.verify_go_provenance({k:v for k,v in clean.items() if k!=missing}, [product], source, 'product')
        with self.assertRaisesRegex(ValueError, 'provenance'):
            build.verify_go_provenance({**clean, 'vcs.revision':'b'*40}, [helper], source, 'helper')
        with self.assertRaisesRegex(ValueError, 'role'):
            build.verify_go_provenance(clean, [product], source, 'helper')
        with self.assertRaisesRegex(ValueError, 'role'):
            build.verify_go_provenance(clean, [helper, helper], source, 'helper')

    def test_native_provenance_excludes_optional_cohort_tags(self):
        source = {'sourceCommit': 'a' * 40}
        clean = {'vcs':'git', 'vcs.modified':'false', 'vcs.revision':source['sourceCommit'], '-trimpath':'true'}
        for kind, path in build.PROGRAM_PATHS.items():
            build.verify_go_provenance(clean, [path], source, kind)
            for tags in ('happy_managed_stcp_owner', 'happy_managed_stcp_helper', 'custom,other'):
                with self.subTest(kind=kind, tags=tags), self.assertRaisesRegex(ValueError, 'build tags'):
                    build.verify_go_provenance({**clean, '-tags':tags}, [path], source, kind)

    def test_plain_tag_override_stops_before_native_compile(self):
        with tempfile.TemporaryDirectory() as temp, patch.object(build, 'ROOT', pathlib.Path(temp).resolve()), \
                patch.object(build, 'source_identity', return_value={}), \
                patch.object(build.subprocess, 'run', side_effect=AssertionError('compiler boundary')) as run:
            frontend_entry_fixture(build.ROOT)
            for flags in ('-p=1 -tags=happy_managed_stcp_owner', '--tags=custom'):
                with patch.dict(os.environ, {'GOFLAGS':flags}), self.assertRaisesRegex(ValueError, 'build tags'):
                    build.build_program(pathlib.Path('happy'), 'linux', 'amd64', 'product', VERSION)
            run.assert_not_called()
            with patch.dict(os.environ, {'GOFLAGS':'-p=1 -mod=readonly'}), \
                    self.assertRaisesRegex(AssertionError, 'compiler boundary'):
                build.build_program(pathlib.Path('happy'), 'linux', 'amd64', 'product', VERSION)
            self.assertEqual(run.call_args.kwargs['env']['GOFLAGS'], '-p=1 -mod=readonly')

    def test_packaged_guides_match_current_operator_contract(self):
        self.assertEqual(build.OPERATOR_GUIDES, OPERATOR_GUIDES)

    def test_offline_operator_guides_are_exact_not_just_present(self):
        for replacement, expected in [(False, "missing"), ((OPERATOR_GUIDES[1], b"stale guide"), "stale"), (("docs/grpc-operator.md", b"stale gRPC guide"), "grpc-stale"), (("docs/ftp-management.md", b"stale FTPS guide"), "ftps-stale"), (("docs/cloud-storage/baidu-native-profile.md", b"stale Baidu guide"), "baidu-profile-stale"), (("docs/cloud-storage/alipan-native-write.md", b"stale Alipan guide"), "alipan-profile-stale")]:
            with self.subTest(expected=expected), tempfile.TemporaryDirectory() as temporary:
                packages = make_legacy(pathlib.Path(temporary), guide_replacement=replacement)
                # make_legacy computes current archive checksums even for missing or stale guides.
                verify.verify_checksums(packages, LEGACY)
                with self.assertRaisesRegex(ValueError, "operator guide"):
                    verify.verify_legacy(packages / LEGACY[0])

    def test_legacy_version_argument_and_paths_unchanged(self):
        script=(REPO/'scripts/package.sh').read_text()
        self.assertIn('version=${1:-candidate-local}',script)
        self.assertIn('name="happy-$version-$target_os-$target_arch"',script)
        self.assertIn('"$directory/docs/"',script)
        for version in ['bad/version', 'bad version', 'bad!']:
            with tempfile.TemporaryDirectory() as temporary:
                result=subprocess.run(['sh',str(REPO/'scripts/package.sh'),version],cwd=temporary,capture_output=True,text=True)
                self.assertNotEqual(result.returncode,0)
                self.assertFalse((pathlib.Path(temporary)/'bin').exists())

sys.dont_write_bytecode = True
import web_build_sbom as sbom

SPEC = importlib.util.spec_from_file_location('verify_packages', REPO / 'scripts/verify-packages.py')
verify = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(verify)
build = verify.build


RETAINED = 'docs/reference/licenses/runtime'
UNIT_TEMPLATE = build.ADAPTER + '/internal/native/assets/happy.service.in'
NOTICE_VERSION = 'native-runtime-notice-fixture'
ARCH = 'amd64'
NOTICE_SOURCE = {'sourceCommit': 'a' * 40, 'sourceTree': 'b' * 40, 'sourceDateEpoch': 1234}
PREFIX = 'licenses/runtime/'
PKCS12 = 'software.sslmate.com__src__go-pkcs12@v0.7.4/LICENSE'
PKCS12_SHA = '05c9cf1167d0584c9192f73a550a2089547e8366114da257f51279ec6a3fc568'
@contextmanager
def owned_package(helper_dependencies=None, *, arch=ARCH):
    """Reuse the exact retained repository notices, not synthetic license text."""
    with tempfile.TemporaryDirectory(prefix='native-notice-fixture-') as temporary:
        root = pathlib.Path(temporary)
        runtime = root / RETAINED
        shutil.copytree(REPO / RETAINED, runtime)
        package = root / 'bin/packages' / ('happy-' + NOTICE_VERSION + '-linux-' + arch)
        for name in [*build.OPERATOR_GUIDES,
                     'README.md', 'THIRD_PARTY_NOTICES.md', 'docs/rollback.md',
                     'docs/local-identity.md', 'docs/password-policy.md',
                     'core.cdx.json', 'web.cdx.json', 'licenses/legacy.txt']:
            path = package / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b'owned unrelated fixture\n')
        checker = (REPO / 'scripts/happy-mcp-read-check.py').read_bytes()
        (package / 'happy-mcp-read-check.py').write_bytes(checker)
        (package / 'happy-mcp-read-check.py').chmod(0o644)
        # This test substitutes compiler evidence and metadata, not the
        # inventory builder or source/archive notice verification.
        products = {}
        inodes = {}
        for kind in ('product', 'helper'):
            path = package / (kind + '-synthetic')
            data = (kind + ' synthetic bytes, never run').encode()
            path.write_bytes(data)
            inodes[path.stat().st_ino] = kind
            products[kind] = {'path': str(path), 'sha256': hashlib.sha256(data).hexdigest(),
                              'sourceCommit': NOTICE_SOURCE['sourceCommit'], 'sourceTree': NOTICE_SOURCE['sourceTree'],
                              'goVersion': 'go' + GO_VERSION, 'os': 'linux', 'arch': arch,
                              'isa': 'v1' if arch == 'amd64' else 'v8.0',
                              'cgoEnabled': False, 'verificationSHA256': '1' * 64}
        raw_index = (REPO / RETAINED / 'inventory.json').read_bytes()
        tracked_template = (REPO / UNIT_TEMPLATE).read_bytes()
        tracked_scripts = {name: (REPO / 'scripts' / name).read_bytes() for name in
                           ('check-native-storage-layout.py', 'acme-public-leaf.py', 'happy-mcp-read-check.py', 'import-linux-first-policy.py')}
        original = json.loads(raw_index)
        dependencies = {module: record['version'] for module, record in original['modules'].items()}

        def output(args, **kwargs):
            if args[0] == 'git':
                if args[:3] != ['git', '--no-optional-locks', '--no-replace-objects'] or kwargs['env']['GIT_NO_LAZY_FETCH'] != '1':
                    raise AssertionError('unexpected tracked-read policy')
                command = args[3:]
                commit = NOTICE_SOURCE['sourceCommit']
                if command == ['rev-parse', commit + '^{tree}'] and kwargs['cwd'] == build.ROOT:
                    return (NOTICE_SOURCE['sourceTree'] + '\n').encode()
                if command[-1] in {commit + ':scripts/' + name for name in tracked_scripts} and kwargs['cwd'] == build.ROOT:
                    script = tracked_scripts[command[-1].split('/')[-1]]
                    if command[:-1] == ['cat-file', '-s']:
                        return f'{len(script)}\n'.encode()
                    if command[:-1] == ['cat-file', 'blob']:
                        return script
                refs = {
                    commit + ':' + RETAINED + '/inventory.json': (root, raw_index),
                    commit + ':' + UNIT_TEMPLATE: (build.ROOT, tracked_template),
                }
                cwd, expected = refs.get(command[-1], (None, None))
                if expected is not None and kwargs['cwd'] == cwd:
                    if command[:-1] == ['cat-file', '-s']:
                        return f'{len(expected)}\n'.encode()
                    if command[:-1] == ['show']:
                        return expected
                raise AssertionError(f'unexpected tracked fixture read: {command!r}')
            if args[:4] != ['sh', 'scripts/go.sh', 'version', '-m']:
                raise AssertionError('unexpected metadata command')
            fd, = kwargs['pass_fds']
            if args[-1] != f'/dev/fd/{fd}':
                raise AssertionError('metadata did not use the held binary')
            kind = inodes[os.fstat(fd).st_ino]
            actual = dependencies if kind == 'product' or helper_dependencies is None else helper_dependencies
            return ('\n'.join([args[-1]+': go'+GO_VERSION, '\tpath\tcommand-line-arguments'] +
                              ['\tdep\t'+name+'\t'+version+'\th1:synthetic' for name,version in sorted(actual.items())]) + '\n')

        with patch.object(build, 'verified_program', side_effect=lambda root, version, arch, kind, source: products[kind]), \
             patch.object(build.subprocess, 'check_output', side_effect=output), patch.object(verify, 'build', build):
            yield root, runtime, package


class NativeOfflineHelp(unittest.TestCase):
    def test_storage_check_uses_pinned_source_and_never_runs_during_build(self):
        with owned_package() as (root, _, _):
            tracked = build.tracked_linux_checker

            def altered(name, commit):
                data = tracked(name, commit)
                return data + b'# changed' if name == 'check-native-storage-layout.py' else data

            with patch.object(build, 'tracked_linux_checker', side_effect=altered):
                with self.assertRaisesRegex(ValueError, 'storage checker differs'):
                    build.inventory(root, NOTICE_VERSION, ARCH, NOTICE_SOURCE)

    def test_public_leaf_tool_binds_exact_source_for_both_linux_targets(self):
        name = 'scripts/acme-public-leaf.py'
        raw = (REPO / name).read_bytes()
        for arch in ('amd64', 'arm64'):
            with self.subTest(arch=arch), owned_package(arch=arch) as (root, _, _):
                inv = build.inventory(root, NOTICE_VERSION, arch, NOTICE_SOURCE)
                rows = {r['path']: r for r in inv['payloadFiles']}
                self.assertIn(name, rows)
                row = rows[name]
                self.assertEqual((row['size'], row['sha256'], row['mode']),
                                 (len(raw), hashlib.sha256(raw).hexdigest(), 0o644))
                for guide in ('docs/acme/native-renewal-preflight.md', 'docs/acme/native-resumed-controller.md'):
                    self.assertIn('python3 -I -B '+name+' --host ', (REPO/guide).read_text())
                    self.assertIn(guide, rows)
                tracked = build.tracked_linux_checker
                def altered(key, commit):
                    return b'different' if key == 'acme-public-leaf.py' else tracked(key, commit)
                with patch.object(build, 'tracked_linux_checker', side_effect=altered):
                    with self.assertRaisesRegex(ValueError, 'ACME public leaf'):
                        build.inventory(root, NOTICE_VERSION, arch, NOTICE_SOURCE)

    def test_first_policy_importer_uses_the_native_release_commit(self):
        name = 'scripts/import-linux-first-policy.py'
        raw = (REPO / name).read_bytes()
        for arch in ('amd64', 'arm64'):
            with self.subTest(arch=arch), owned_package(arch=arch) as (root, _, _):
                inv = build.inventory(root, NOTICE_VERSION, arch, NOTICE_SOURCE)
                row, = (r for r in inv['payloadFiles'] if r['path'] == name)
                self.assertEqual((row['mode'], row['size'], row['sha256']),
                                 (0o644, len(raw), hashlib.sha256(raw).hexdigest()))
                tracked = build.tracked_linux_checker

                def altered(key, commit):
                    return b'different' if key == build.POLICY_IMPORTER else tracked(key, commit)

                with patch.object(build, 'tracked_linux_checker', side_effect=altered):
                    with self.assertRaisesRegex(ValueError, 'policy importer differs'):
                        build.inventory(root, NOTICE_VERSION, arch, NOTICE_SOURCE)

    def test_native_help_includes_recovery_commands_for_both_architectures(self):
        prefix = 'packaging/native/openwrt-procd/'
        for arch in ('amd64', 'arm64'):
            with self.subTest(arch=arch), owned_package(arch=arch) as (root, _, _):
                inv = build.inventory(root, NOTICE_VERSION, arch, NOTICE_SOURCE)
                entries = {row['path']: row for row in inv['payloadFiles']}
                for name in ('prepare-split-uci.py', 'prepare-disabled-restore.py', 'check-installed-ipk.sh'):
                    key = prefix + name
                    self.assertTrue(key in entries, key)
                    row = entries[key]
                    expected = (REPO / key).read_bytes()
                    self.assertEqual(pathlib.Path(row['sourcePath']).read_bytes(), expected)
                    self.assertEqual((row['sha256'], row['size'], row['mode']),
                                     (hashlib.sha256(expected).hexdigest(), len(expected), 0o644))

    def test_packaged_openwrt_feed_clients_need_no_checkout(self):
        prefix = "packaging/native/openwrt-procd/"
        entries = ("prepare-feed-client.py", "check-apk-feed-candidate.py", "feed-client-contract.py")
        with owned_package() as (root, _, _):
            inv = build.inventory(root, NOTICE_VERSION, ARCH, NOTICE_SOURCE)
            rows = {f["path"]: f for f in inv["payloadFiles"]}
            # Assemble the actual inventory-selected offline helper bytes
            # into a small owned archive, then test only its extracted files.
            archive = root / "offline-help.tgz"
            with tarfile.open(archive, "w:gz") as out:
                for name in entries:
                    row = rows[prefix + name]
                    out.add(row["sourcePath"], arcname=prefix + name)
            extracted = root / "offline-help"
            with tarfile.open(archive, "r:gz") as packed:
                self.assertEqual(packed.getnames(), [prefix + n for n in entries])
                packed.extractall(extracted, filter="data")
            tool = extracted / prefix

            def invoke(name, *args):
                return subprocess.run([sys.executable, "-IBS", str(tool/name), *args], cwd=extracted,
                                      capture_output=True, text=True, timeout=8)

            arch = root / "package-arch"
            dev = root / "openwrt_release"
            for series, version, observation in (
                    ("25.12", "25.12.6", "x86_64\n"), ("24.10", "24.10.8", "arch x86_64 10\n")):
                arch.write_text(observation)
                dev.write_text("DISTRIB_ID='OpenWrt'\nDISTRIB_TARGET='x86/64'\nDISTRIB_ARCH='x86_64'\n"
                               f"DISTRIB_RELEASE='{version}'\n")
                args = ("--series", series, "--arch", "x86_64", "--channel", "stable",
                        "--device-facts", str(dev), str(arch))
                good = invoke(entries[0], *args)
                self.assertEqual((good.returncode, good.stdout), (0, "device-feed-inputs-match no-install-authority\n"),
                                 good.stderr)
                arch.write_text("aarch64_generic\n")
                self.assertNotEqual(invoke(entries[0], *args).returncode, 0)

            query = root / "apk-query.json"
            commit = "a"*40
            url = f"https://raw.githubusercontent.com/huluohu/Happy/{commit}/v1.2.3/25.12/x86_64"
            row = {"name": "happy", "version": "1.2.3-r0", "arch": "x86_64",
                   "repositories": [url + "/packages.adb"], "download-url": url + "/happy-1.2.3-r0-x86_64.apk"}
            args = ("--query", str(query), "--release", "v1.2.3", "--arch", "x86_64", "--feed-commit", commit)
            query.write_text(json.dumps([row]))
            result = invoke(entries[1], *args)
            self.assertEqual((result.returncode, result.stdout), (0, "apk-index-candidate-matched no-install-authority\n"),
                             result.stderr)
            row["repositories"] = [url.replace(commit, "b"*40) + "/packages.adb"]
            query.write_text(json.dumps([row]))
            self.assertNotEqual(invoke(entries[1], *args).returncode, 0)

    def test_native_help_tree_is_exact_and_all_local_links_resolve(self):
        paths = (
            'docs/native-linux-systemd.md',
            'docs/platform-installation-matrix.md',
            'packaging/native/openwrt-procd/README.md',
            'packaging/native/openwrt-procd/check-first-install.sh',
            'packaging/native/openwrt-procd/check-upgrade-space.sh',
            'packaging/native/openwrt-procd/check-boot-registration.sh',
            'packaging/native/openwrt-procd/verify-mounted-procd-registration.py',
            'docs/files/owned-folders.md',
            'scripts/check-native-storage-layout.py',
        )
        with owned_package() as (root, _, _):
            inv = build.inventory(root, NOTICE_VERSION, ARCH, NOTICE_SOURCE)
            entries = {row['path']: row for row in inv['payloadFiles']}
            guide = pathlib.Path(entries[paths[0]]['sourcePath']).read_text()
            self.assertIn('](platform-installation-matrix.md)', guide)
            for name in paths:
                row = entries[name]
                expected = (REPO / name).read_bytes()
                self.assertEqual(pathlib.Path(row['sourcePath']).read_bytes(), expected)
                self.assertEqual((row['sha256'], row['size'], row['mode']),
                                 (hashlib.sha256(expected).hexdigest(), len(expected), 0o644))
                if name.endswith('.md'):
                    for link in re.findall(r'\]\(([^)]+)\)', expected.decode()):
                        if link.startswith('https://') or link.startswith('#'):
                            continue
                        target = posixpath.normpath(posixpath.join(posixpath.dirname(name), link.split('#', 1)[0]))
                        self.assertFalse(target.startswith(('/', '../')), (name, link))
                        self.assertIn(target, entries, (name, link))


class NativeMCPChecker(unittest.TestCase):
    def test_stage_linux_only_and_reject_replaced_script(self):
        name = 'happy-mcp-read-check.py'
        raw = (REPO / 'scripts' / name).read_bytes()
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp).resolve()
            for rel in OPERATOR_GUIDES:
                dst = root / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(REPO / rel, dst)
            # Use the actual source blob for this private stage; no product execution.
            self.assertEqual(build.tracked_mcp_checker(), raw)
            layout = (REPO / 'scripts' / build.STORAGE_CHECKER).read_bytes()
            self.assertEqual(build.tracked_linux_checker(build.STORAGE_CHECKER, 'HEAD'), layout)
            self.assertEqual(build.tracked_linux_checker('acme-public-leaf.py', 'HEAD'),
                             (REPO / 'scripts/acme-public-leaf.py').read_bytes())
            with patch.object(build, 'ROOT', root), patch.object(build, 'tracked_mcp_checker', return_value=raw), \
                    patch.object(build, 'tracked_linux_checker', side_effect=lambda key, commit:
                                 (REPO / 'scripts' / key).read_bytes()) as read_storage:
                for package in LEGACY:
                    directory = root / 'bin/packages' / package.removesuffix('.tar.gz')
                    directory.mkdir(parents=True)
                    build.copy_operator_guides(directory)
                    if '-linux-' in package:
                        self.assertEqual((directory / name).read_bytes(), raw)
                        self.assertEqual((directory / name).stat().st_mode & 0o7777, 0o644)
                    else:
                        self.assertFalse((directory / name).exists())
                    script = directory / 'scripts' / build.STORAGE_CHECKER
                    if '-linux-' in package:
                        self.assertEqual(script.read_bytes(), layout)
                        self.assertEqual(script.stat().st_mode & 0o7777, 0o644)
                    else:
                        self.assertFalse(script.exists())
                    leaf = directory / 'scripts/acme-public-leaf.py'
                    if '-linux-' in package:
                        self.assertEqual(leaf.read_bytes(), (REPO / 'scripts/acme-public-leaf.py').read_bytes())
                        self.assertEqual(leaf.stat().st_mode & 0o7777, 0o644)
                    else:
                        self.assertFalse(leaf.exists())
                    policy = directory / 'scripts/import-linux-first-policy.py'
                    if '-linux-' in package:
                        self.assertEqual(policy.read_bytes(), (REPO / 'scripts/import-linux-first-policy.py').read_bytes())
                        self.assertEqual(policy.stat().st_mode & 0o7777, 0o644)
                    else:
                        self.assertFalse(policy.exists())
                self.assertEqual(read_storage.call_count, 6)
                read_storage.assert_any_call('import-linux-first-policy.py', 'HEAD')
                read_storage.assert_any_call(build.STORAGE_CHECKER, 'HEAD')
                read_storage.assert_any_call('acme-public-leaf.py', 'HEAD')
        with owned_package() as (root, _, package):
            (package / name).write_bytes(raw + b'# changed')
            with self.assertRaisesRegex(ValueError, 'MCP checker differs'):
                build.inventory(root, NOTICE_VERSION, ARCH, NOTICE_SOURCE)

    def test_portable_refuses_missing_or_executable_storage_checker(self):
        for mode in (None, 0o755):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as tmp:
                packages = make_legacy(pathlib.Path(tmp), layout_mode=mode)
                with self.assertRaisesRegex(ValueError, 'Linux storage checker'):
                    verify.verify_legacy(packages / LEGACY[0])

    def test_portable_public_leaf_checker_is_exact_non_executable_data(self):
        for mode in (None, 0o755, 0o644):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as tmp:
                packages = make_legacy(pathlib.Path(tmp), leaf_mode=mode)
                for archive in LEGACY[:2]:
                    if mode == 0o644:
                        tracked = build.tracked_linux_checker
                        def altered(key, commit):
                            return b'altered' if key == 'acme-public-leaf.py' else tracked(key, commit)
                        with patch.object(verify.build, 'tracked_linux_checker', side_effect=altered):
                            with self.assertRaisesRegex(ValueError, 'ACME public leaf'):
                                verify.verify_legacy(packages / archive)
                    else:
                        with self.assertRaisesRegex(ValueError, 'ACME public leaf'):
                            verify.verify_legacy(packages / archive)

    def test_portable_policy_importer_is_required_and_not_executable(self):
        for mode in (None, 0o755):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as tmp:
                packages = make_legacy(pathlib.Path(tmp), policy_mode=mode)
                for archive in LEGACY[:2]:
                    with self.assertRaisesRegex(ValueError, 'policy importer'):
                        verify.verify_legacy(packages / archive)

    def test_portable_member_matches_tracked_checker(self):
        with tempfile.TemporaryDirectory() as tmp:
            packages = make_legacy(pathlib.Path(tmp))
            for package in LEGACY:
                hashes = verify.verify_legacy(packages / package)
                self.assertEqual('happy-mcp-read-check.py' in hashes, '-linux-' in package)
                self.assertEqual('scripts/check-native-storage-layout.py' in hashes, '-linux-' in package)
                self.assertEqual('scripts/import-linux-first-policy.py' in hashes, '-linux-' in package)
                self.assertEqual('scripts/acme-public-leaf.py' in hashes, '-linux-' in package)
            with patch.object(build, 'tracked_mcp_checker', return_value=build.tracked_mcp_checker()), \
                    patch.object(build, 'tracked_linux_checker', return_value=b'changed'):
                with self.assertRaisesRegex(ValueError, 'Linux storage checker'):
                    verify.verify_legacy(packages / LEGACY[1])
            with patch.object(build, 'tracked_mcp_checker', return_value=b'changed'):
                with self.assertRaisesRegex(ValueError, 'Linux MCP checker'):
                    verify.verify_legacy(packages / LEGACY[0])


class NativeUnitTemplate(unittest.TestCase):
    def test_verify_refuses_resealed_template_matching_archive_and_staging(self):
        with owned_package() as (root, _, package):
            clean = build.inventory(root, NOTICE_VERSION, ARCH, NOTICE_SOURCE)
            staged_source = root / 'source-shadow'
            for rel in (*build.NATIVE_OFFLINE_HELP, UNIT_TEMPLATE):
                target = staged_source / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(REPO / rel, target)
            staged_template = staged_source / UNIT_TEMPLATE
            original = staged_template.read_bytes()
            altered = original.replace(b'Restart=no', b'Restart=on-failure', 1)
            self.assertNotEqual(altered, original)
            staged_template.write_bytes(altered)

            # The edited staged template, inventory sidecar, manifest row and
            # archive member all agree. None proves this is the source blob.
            signed = copy.deepcopy(clean)
            matching_rows = {}
            for row in signed['payloadFiles']:
                rel = row['path']
                if rel in build.NATIVE_OFFLINE_HELP or rel == 'happy.service.in':
                    staged = staged_source / (UNIT_TEMPLATE if rel == 'happy.service.in' else rel)
                    body = staged.read_bytes()
                    row.update(sourcePath=str(staged), sha256=hashlib.sha256(body).hexdigest(), size=len(body))
                matching_rows[rel] = row
            evidence = build.evidence_dir(root, NOTICE_VERSION)
            evidence.mkdir(parents=True)
            (evidence / (ARCH + '-inventory.json')).write_bytes(build.json_bytes(signed))
            product = {'path': 'happy', 'mode': 0o755,
                       'size': (package / 'product-synthetic').stat().st_size,
                       'sha256': signed['product']['sha256']}
            helper = {'path': 'happy-native', 'mode': 0o755,
                      'size': (package / 'helper-synthetic').stat().st_size,
                      'sha256': signed['helper']['sha256']}
            manifest = {**NOTICE_SOURCE, 'releaseId': 'candidate-' + NOTICE_SOURCE['sourceCommit'],
                        'releaseSequence': 1, 'upgradeFrom': [],
                        'files': [product, helper, *[{k: row[k] for k in ('path', 'mode', 'size', 'sha256')}
                                                     for row in matching_rows.values()]]}
            members = {name: (row['mode'], pathlib.Path(row['sourcePath']).read_bytes())
                       for name, row in matching_rows.items()}
            members.update({'manifest.json': (0o644, build.json_bytes(manifest)),
                            'happy': (0o755, (package / 'product-synthetic').read_bytes()),
                            'happy-native': (0o755, (package / 'helper-synthetic').read_bytes())})
            archive = package.parent / ('happy-native-' + NOTICE_VERSION + '-linux-' + ARCH + '.tar.gz')
            with tarfile.open(archive, 'w:gz', format=tarfile.USTAR_FORMAT) as output:
                for name, (mode, body) in sorted(members.items()):
                    member = tarfile.TarInfo(name)
                    member.mode, member.size = mode, len(body)
                    output.addfile(member, io.BytesIO(body))
            with tarfile.open(archive) as sealed:
                self.assertEqual(sealed.extractfile('happy.service.in').read(), altered)
            checksum = verify.native_archive_digest(archive)
            with patch.object(build, 'ROOT', staged_source), \
                 patch.object(build, 'build_bundle', side_effect=AssertionError('strict rebuild reached')) as rebuild, \
                 patch.object(verify.tarfile, 'open', side_effect=AssertionError('archive parser reached')) as parse:
                with self.assertRaisesRegex(ValueError, 'Native unit template differs from exact source commit'):
                    verify.verify_native(root, NOTICE_VERSION, ARCH, NOTICE_SOURCE, {'happy': product['sha256']}, checksum)
                rebuild.assert_not_called()
                parse.assert_not_called()


class NativeRuntimeNotices(unittest.TestCase):
    def test_retained_versions_match_root_requirements(self):
        # The synthetic linked-module fixture derives from the inventory itself.
        # Check it independently before the first expensive product build.
        modules = json.loads((REPO / RETAINED / 'inventory.json').read_bytes())['modules']
        requirements = {}
        for line in (REPO / 'go.mod').read_text().splitlines():
            fields = line.split('//', 1)[0].strip().removeprefix('require ').split()
            if len(fields) == 2 and fields[1].startswith('v'):
                requirements[fields[0]] = fields[1]
        for name, record in modules.items():
            with self.subTest(module=name):
                self.assertEqual(record['version'], requirements.get(name))

    def test_inventory_contains_exact_native_only_retained_notice_tree(self):
        with owned_package() as (root, runtime, package):
            inventory_bytes = (runtime / 'inventory.json').read_bytes()
            records = json.loads(inventory_bytes)['modules']
            expected = {PREFIX + name: digest for entry in records.values()
                        for name,digest in entry['files'].items()}
            self.assertEqual(expected[PREFIX + PKCS12], PKCS12_SHA)
            expected[PREFIX + 'inventory.json'] = hashlib.sha256(inventory_bytes).hexdigest()
            result = build.inventory(root, NOTICE_VERSION, ARCH, NOTICE_SOURCE)
            added = {row['path']: row for row in result['payloadFiles'] if row['path'].startswith(PREFIX)}
            self.assertEqual(
                sorted(added), sorted(expected),
                f'native-only runtime payload omitted {len(expected) - len(added)} of {len(expected)} exact members')
            for name, digest in expected.items():
                row = added[name]
                retained = runtime / name.removeprefix(PREFIX)
                self.assertEqual((row['sha256'], row['size'], row['mode']), (digest, retained.stat().st_size, 0o644))
                self.assertEqual(pathlib.Path(row['sourcePath']).read_bytes(), retained.read_bytes())
            self.assertFalse((package / PREFIX).exists(), 'legacy staging layout changed')
            self.assertIn('licenses/legacy.txt', {row['path'] for row in result['payloadFiles']})

    def test_native_inventory_refuses_missing_runtime_notice(self):
        with owned_package() as (root, runtime, _):
            (runtime / PKCS12).unlink()
            with self.assertRaises((OSError, ValueError)):
                build.inventory(root, NOTICE_VERSION, ARCH, NOTICE_SOURCE)

    def test_native_inventory_refuses_changed_runtime_notice(self):
        with owned_package() as (root, runtime, _):
            notice = runtime / PKCS12
            original = notice.read_bytes()
            notice.write_bytes(bytes([original[0] ^ 1]) + original[1:])
            with self.assertRaises((OSError, ValueError)):
                build.inventory(root, NOTICE_VERSION, ARCH, NOTICE_SOURCE)

    def test_native_inventory_refuses_missing_runtime_index(self):
        with owned_package() as (root, runtime, _):
            (runtime / 'inventory.json').unlink()
            with self.assertRaises((OSError, ValueError)):
                build.inventory(root, NOTICE_VERSION, ARCH, NOTICE_SOURCE)

    def test_refuses_helper_only_missing_module_or_stale_version(self):
        for dependencies in ({'example.test/helper': 'v1.0.0'},
                             {'software.sslmate.com/src/go-pkcs12': 'v0.7.3'}):
            with self.subTest(linked=dependencies), owned_package(dependencies) as (root, _, _):
                with self.assertRaisesRegex(ValueError, 'linked runtime module'):
                    build.inventory(root, NOTICE_VERSION, ARCH, NOTICE_SOURCE)

    def test_refuses_self_consistent_but_untracked_notice_inventory(self):
        with owned_package() as (root, runtime, _):
            notice = runtime / PKCS12
            notice.write_bytes(notice.read_bytes() + b'x')
            index = runtime / 'inventory.json'
            raw = index.read_bytes().replace(PKCS12_SHA.encode(), hashlib.sha256(notice.read_bytes()).hexdigest().encode())
            index.write_bytes(raw)
            with self.assertRaisesRegex(ValueError, 'exact source commit'):
                build.inventory(root, NOTICE_VERSION, ARCH, NOTICE_SOURCE)

    def test_refuses_runtime_namespace_collision_and_parent_symlink(self):
        with owned_package() as (root, runtime, package):
            (package / PREFIX).mkdir()
            with self.assertRaisesRegex(ValueError, 'runtime notice namespace'):
                build.inventory(root, NOTICE_VERSION, ARCH, NOTICE_SOURCE)
        with owned_package() as (root, runtime, _):
            module = (runtime / PKCS12).parent
            target = runtime.parent / 'alternate-notice-root'
            module.rename(target)
            module.symlink_to(target, target_is_directory=True)
            with self.assertRaises((OSError, ValueError)):
                build.inventory(root, NOTICE_VERSION, ARCH, NOTICE_SOURCE)

    def test_verifier_checks_notice_and_help_bytes_after_strict_rebuild_and_equality(self):
        help_member = 'docs/platform-installation-matrix.md'
        unit_member = 'happy.service.in'
        scenarios = (
            ('happy-mcp-read-check.py', 'member', 'Native MCP checker differs'),
            ('happy-mcp-read-check.py', 'changed-member', 'Native MCP checker differs'),
            ('happy-mcp-read-check.py', 'duplicate-manifest-row', 'Native MCP checker differs'),
            (unit_member, 'member', 'Native unit template member missing'),
            (unit_member, 'member-and-manifest', 'Native unit template member missing'),
            (unit_member, 'changed-member', 'Native unit template bytes or metadata differ'),
            (unit_member, 'duplicate-manifest-row', 'Native unit template manifest row duplicated'),
            (unit_member, 'stale-sidecar', 'Native inventory source/binary/payload/evidence differs'),
            (PREFIX + PKCS12, 'member', 'Native runtime notice member set differs'),
            (PREFIX + PKCS12, 'member-and-manifest', 'Native runtime notice member set differs'),
            (PREFIX + PKCS12, 'changed-member', 'Native runtime notice bytes or metadata differ'),
            (PREFIX + PKCS12, 'stale-sidecar', 'Native runtime notice inventory missing or stale'),
            (help_member, 'member', 'Native offline help member missing'),
            (help_member, 'member-and-manifest', 'Native offline help member missing'),
            (help_member, 'changed-member', 'Native offline help bytes or metadata differ'),
            (help_member, 'stale-sidecar', 'Native inventory source/binary/payload/evidence differs'),
            ('scripts/import-linux-first-policy.py', 'member-and-manifest', 'Native offline help member missing'),
            ('scripts/import-linux-first-policy.py', 'duplicate-manifest-row', 'Native offline help bytes or metadata differ'),
            ('scripts/import-linux-first-policy.py', 'changed-member', 'Native offline help bytes or metadata differ'),
            ('scripts/acme-public-leaf.py', 'member-and-manifest', 'Native offline help member missing'),
            ('scripts/acme-public-leaf.py', 'changed-member', 'Native offline help bytes or metadata differ'),
            ('scripts/check-native-storage-layout.py', 'member-and-manifest', 'Native offline help member missing'),
            ('scripts/check-native-storage-layout.py', 'changed-member', 'Native offline help bytes or metadata differ'),
            ('scripts/check-native-storage-layout.py', 'stale-sidecar', 'Native inventory source/binary/payload/evidence differs'),
            ('packaging/native/openwrt-procd/prepare-split-uci.py', 'member-and-manifest',
             'Native offline help member missing'),
            ('packaging/native/openwrt-procd/prepare-split-uci.py', 'changed-member',
             'Native offline help bytes or metadata differ'),
            ('packaging/native/openwrt-procd/prepare-disabled-restore.py', 'member-and-manifest',
             'Native offline help member missing'),
            ('packaging/native/openwrt-procd/check-installed-ipk.sh', 'changed-member',
             'Native offline help bytes or metadata differ'),
            (help_member, 'exact', None),
        )
        for omitted, variant, reason in scenarios:
            with self.subTest(member=omitted, variant=variant), owned_package() as (root, _, package):
                inv = build.inventory(root, NOTICE_VERSION, ARCH, NOTICE_SOURCE)
                evidence = build.evidence_dir(root, NOTICE_VERSION)
                evidence.mkdir(parents=True)
                sidecar = inv if variant != 'stale-sidecar' else {
                    **inv, 'payloadFiles': [entry for entry in inv['payloadFiles'] if entry['path'] != omitted]}
                (evidence / (ARCH + '-inventory.json')).write_bytes(build.json_bytes(sidecar))
                product = {'path': 'happy', 'mode': 0o755,
                           'size': (package / 'product-synthetic').stat().st_size,
                           'sha256': inv['product']['sha256']}
                manifest_files = [{k: entry[k] for k in ('path', 'mode', 'size', 'sha256')}
                                  for entry in inv['payloadFiles'] if not (variant == 'member-and-manifest' and entry['path'] == omitted)]
                if variant == 'duplicate-manifest-row':
                    manifest_files += [next(row.copy() for row in manifest_files if row['path'] == omitted)]
                manifest = {**NOTICE_SOURCE, 'releaseId': 'candidate-' + NOTICE_SOURCE['sourceCommit'],
                            'releaseSequence': 1, 'upgradeFrom': [], 'files': [product, *manifest_files]}
                archive = package.parent / ('happy-native-' + NOTICE_VERSION + '-linux-' + ARCH + '.tar.gz')
                members = {entry['path']: (entry['mode'], pathlib.Path(entry['sourcePath']).read_bytes())
                           for entry in inv['payloadFiles'] if not (variant in ('member', 'member-and-manifest') and entry['path'] == omitted)}
                if variant == 'changed-member':
                    mode, original = members[omitted]
                    members[omitted] = mode, bytes([original[0] ^ 1]) + original[1:]
                members['happy'] = (product['mode'], (package / 'product-synthetic').read_bytes())
                members['manifest.json'] = (0o644, build.json_bytes(manifest))
                with tarfile.open(archive, 'w:gz', format=tarfile.USTAR_FORMAT) as handle:
                    for name,(mode,contents) in sorted(members.items()):
                        member = tarfile.TarInfo(name)
                        member.mode, member.size = mode, len(contents)
                        handle.addfile(member, io.BytesIO(contents))
                parsed = []
                real_open = tarfile.open

                def rebuild_fixture(inventory, source, target):
                    # Simulate an already strictly verified Go result with
                    # the same bytes only to reach the subsequent assertions.
                    shutil.copyfile(archive, target)

                def observe_parse(path, *args, **kwargs):
                    self.assertNotEqual(path, archive, 'candidate itself must not be opened as tar')
                    parsed.append(path)
                    return real_open(path, *args, **kwargs)

                with patch.object(build, 'build_bundle', side_effect=rebuild_fixture) as rebuild, \
                     patch.object(verify.tarfile, 'open', side_effect=observe_parse):
                    if reason is None:
                        result = verify.verify_native(root, NOTICE_VERSION, ARCH, NOTICE_SOURCE, {'happy': product['sha256']})
                        self.assertEqual(result, hashlib.sha256(members['manifest.json'][1]).hexdigest())
                        # Exercise only the exact trusted helper from this owned USTAR fixture.
                        name = 'packaging/native/openwrt-procd/prepare-split-uci.py'
                        with real_open(archive, 'r:gz') as bundle:
                            script = bundle.extractfile(name).read()
                        self.assertEqual(script, (REPO / name).read_bytes())
                        tool = root / 'prepare-split-uci.py'
                        tool.write_bytes(script)
                        tool.chmod(0o644)
                        app = '80dc07a4-b8e9-4d0c-91ef-1cb709a8d956'
                        files = '31cc1034-7667-4a23-81e6-cd8fbbd36510'
                        config = (REPO / name).parent / 'files/happy.config'
                        cmd = [sys.executable, '-IB', str(tool), '--approved-app-uuid', app,
                               '--approved-files-uuid', files, '--approved-port', '17007']
                        plan = subprocess.run(cmd, input=config.read_bytes(), capture_output=True, timeout=5, check=True)
                        self.assertEqual(plan.stdout, (
                            "set happy.main.enabled=0\nset happy.main.management_transport=https\n"
                            "set happy.main.port=17007\n" + f"set happy.main.mount_uuid={app}\n"
                            f"set happy.main.user_files_uuid={files}\nset happy.main.storage=mounted\n").encode())
                        refused = subprocess.run(cmd, input=config.read_bytes()+b'# edited\n',
                                                 capture_output=True, timeout=5)
                        self.assertNotEqual(refused.returncode, 0)
                        self.assertEqual(refused.stdout, b'')
                    else:
                        with self.assertRaisesRegex(ValueError, reason):
                            verify.verify_native(root, NOTICE_VERSION, ARCH, NOTICE_SOURCE, {'happy': product['sha256']})
                    if variant == 'stale-sidecar':
                        rebuild.assert_not_called()
                        self.assertEqual(parsed, [])
                    else:
                        rebuild.assert_called_once()
                        self.assertEqual(len(parsed), 1)

    def test_native_checksum_rejects_sparse_oversize_and_fifo(self):
        with owned_package() as (_, _, package):
            name = 'happy-native-' + NOTICE_VERSION + '-linux-' + ARCH + '.tar.gz'
            candidate = package.parent / name
            (package.parent / 'SHA256SUMS').write_text('0' * 64 + '  ' + name + '\n')
            with candidate.open('wb') as handle:
                handle.truncate((1 << 30) + 1)  # Sparse: no large data write.
            with patch.object(build, 'digest', side_effect=AssertionError('used legacy digest')):
                with self.assertRaisesRegex(ValueError, 'Native compressed archive limit'):
                    verify.verify_checksums(package.parent, [name], [name])
                candidate.unlink()
                os.mkfifo(candidate)
                with self.assertRaisesRegex(ValueError, 'Native compressed archive must be regular'):
                    verify.verify_checksums(package.parent, [name], [name])

    def test_native_digest_refuses_in_place_mutation(self):
        with owned_package() as (_, _, package):
            candidate = package.parent / 'native.tar.gz'
            candidate.write_bytes(b'old')
            self.assertEqual(verify.native_archive_digest(candidate), hashlib.sha256(b'old').hexdigest())
            old = candidate.stat()
            read = os.read

            def mutate(fd, count):
                chunk = read(fd, count)
                if chunk:
                    candidate.write_bytes(b'new')  # Same size/same inode.
                    os.utime(candidate, ns=(old.st_atime_ns, old.st_mtime_ns - 1_000_000_000))
                return chunk

            with patch.object(verify.os, 'read', side_effect=mutate):
                with self.assertRaisesRegex(ValueError, 'Native compressed archive changed'):
                    verify.native_archive_digest(candidate)

    def test_nonmatching_candidate_refuses_before_python_tar_parsing(self):
        with owned_package() as (root, _, package):
            inventory = build.inventory(root, NOTICE_VERSION, ARCH, NOTICE_SOURCE)
            evidence = build.evidence_dir(root, NOTICE_VERSION)
            evidence.mkdir(parents=True)
            (evidence / (ARCH + '-inventory.json')).write_bytes(build.json_bytes(inventory))
            candidate = package.parent / ('happy-native-' + NOTICE_VERSION + '-linux-' + ARCH + '.tar.gz')
            candidate.write_bytes(b'untrusted candidate that must not be parsed')

            def different_rebuild(inventory, source, target):
                target.write_bytes(b'different strict result')

            with patch.object(build, 'build_bundle', side_effect=different_rebuild) as rebuild, \
                 patch.object(verify.tarfile, 'open', side_effect=AssertionError('untrusted tar parser reached')) as parse:
                with self.assertRaisesRegex(ValueError, 'Native bundle is not deterministic'):
                    verify.verify_native(root, NOTICE_VERSION, ARCH, NOTICE_SOURCE, {})
                rebuild.assert_called_once()
                parse.assert_not_called()



class SingleLinuxTarget(unittest.TestCase):
    def test_arm64_build_checksums_and_handoff_are_separate(self):
        root = pathlib.Path(self.enterContext(tempfile.TemporaryDirectory()))
        packages = root/'bin/packages'
        packages.mkdir(parents=True)
        build.evidence_dir(root, VERSION).mkdir(parents=True)
        for other in ('SHA256SUMS', 'SHA256SUMS.linux', 'SHA256SUMS.linux-amd64', LEGACY[0]):
            (packages/other).write_bytes(b'preserve')
        mode_args = ['--linux-arm64', VERSION]
        version, mode = build.package_selection(mode_args)
        legacy, native = build.archive_names(version, **mode)
        self.assertEqual((legacy, native), ([LEGACY[1]], [f'happy-native-{VERSION}-linux-arm64.tar.gz']))
        (packages/legacy[0]).write_bytes(b'portable fixture')
        for key, value in dict(ROOT=root, source_identity=lambda *args:NOTICE_SOURCE,
                               verified_program=lambda *args: 'product', product_web_pin=lambda *args:'pin',
                               inventory=lambda *args:dict(product='product'),
                               build_bundle=lambda path, source, out:out.write_bytes(b'bundle fixture')).items():
            self.enterContext(patch.object(build, key, value))
        helper = self.enterContext(patch.object(build, 'build_program'))
        for operation in ('native', 'checksums'):
            with patch.object(sys, 'argv', ['native-packages.py', operation, *mode_args]):
                build.main()
        helper.assert_called_once_with(root/f'bin/native-helper/happy-native-{VERSION}-linux-arm64',
                                       'linux', 'arm64', 'helper', VERSION)
        self.assertFalse((packages/f'happy-native-{VERSION}-linux-amd64.tar.gz').exists())
        self.assertEqual(build.checksum_name(**mode), 'SHA256SUMS.linux-arm64')
        for other in ('SHA256SUMS', 'SHA256SUMS.linux', 'SHA256SUMS.linux-amd64', LEGACY[0]):
            self.assertEqual((packages/other).read_bytes(), b'preserve')
        digest = build.digest(packages/native[0])
        with (patch.object(pathlib.Path, 'cwd', return_value=root),
              patch.object(verify, 'verify_legacy', return_value={'happy':'fixture'}) as portable,
              patch.object(verify, 'verify_native', return_value=dict(bundle=native[0], bundleSHA256=digest)) as bundle,
              patch.object(sys, 'argv', ['verify-packages.py', '--native-handoff', *mode_args]),
              patch('sys.stdout', new=io.StringIO()) as stdout):
            verify.main()
            self.assertEqual(portable.call_args.args[0], packages/legacy[0])
            self.assertEqual(bundle.call_args.args[2], 'arm64')
            self.assertEqual(json.loads(stdout.getvalue())['artifacts'], [bundle.return_value])
            (packages/native[0]).write_bytes(b'changed')
            with self.assertRaisesRegex(ValueError, 'checksum differs'):
                verify.main()
            bundle.assert_called_once()
        for conflicting in ({'linux_only':True}, {'amd64_only':True}):
            with self.assertRaises(ValueError):
                build.archive_names(VERSION, arm64_only=True, **conflicting)
        with self.assertRaises(ValueError):
            build.native_bundles(VERSION, arm64_only=True, approved_amd64='a'*64)

    def test_shell_refuses_only_selected_occupied_target_before_build(self):
        root = pathlib.Path(self.enterContext(tempfile.TemporaryDirectory()))
        packages = root/'bin/packages'
        packages.mkdir(parents=True)
        for name in LEGACY[:2]:
            (packages/name).write_bytes(b'preserve')
        for option, expected in (('--linux-arm64', LEGACY[1]), ('--linux-amd64', LEGACY[0]),
                                 ('--linux-only', LEGACY[0])):
            result = subprocess.run(['sh', REPO/'scripts/package.sh', option, VERSION],
                                    cwd=root, capture_output=True, text=True, timeout=10)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('Package artifact name already occupied: bin/packages/'+expected, result.stderr)
            self.assertEqual((packages/expected).read_bytes(), b'preserve')


class NativeProductCohortPreflight(unittest.TestCase):
    def test_missing_or_stale_product_refuses_before_any_output_or_helper_build(self):
        source = {"sourceCommit": "1" * 40, "sourceTree": "2" * 40, "sourceDateEpoch": 1}
        cases = (
            ("amd64", FileNotFoundError("missing product record"), ["amd64"]),
            ("arm64", ValueError("Build evidence source/epoch differs"), ["amd64", "arm64"]),
        )
        for failed, error, expected in cases:
            with self.subTest(arch=failed):
                seen = []

                def verify(root, version, arch, kind, identity):
                    self.assertEqual((root, version, kind, identity), (build.ROOT, VERSION, "product", source))
                    seen.append(arch)
                    if arch == failed:
                        raise error

                with (patch.object(build, "source_identity", return_value=source),
                      patch.object(pathlib.Path, "exists", return_value=False),
                      patch.object(pathlib.Path, "is_symlink", return_value=False),
                      patch.object(pathlib.Path, "mkdir") as mkdir,
                      patch.object(build, "build_program") as compile_helper,
                      patch.object(build, "verified_program", side_effect=verify)):
                    with self.assertRaisesRegex(ValueError, "linux/" + failed + " product is not ready"):
                        build.native_bundles(VERSION)
                    mkdir.assert_not_called()
                    compile_helper.assert_not_called()
                    self.assertEqual(seen, expected)


class NativeManagerDependencies(unittest.TestCase):
    def test_package_manager_does_not_compile_application_core(self):
        result = subprocess.run(
            ['sh', 'scripts/go.sh', 'list', '-deps', './packaging/native/linux-systemd/cmd/happy-native'],
            cwd=REPO, env={**os.environ, **build.target_environment('linux', 'amd64')},
            text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True,
        )
        self.assertNotIn('happy.local/happy/internal/core', result.stdout.splitlines())


class NativeFixtureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory(prefix='task6-packages-')
        cls.root = pathlib.Path(cls.temporary.name)
        cls.packages = make_legacy(cls.root)
        shutil.copytree(REPO / build.RUNTIME_NOTICE_ROOT, cls.root / build.RUNTIME_NOTICE_ROOT)
        cls.source = {'sourceCommit': subprocess.check_output(['git','rev-parse','HEAD'],cwd=REPO,text=True).strip(),
                      'sourceTree': subprocess.check_output(['git','rev-parse','HEAD^{tree}'],cwd=REPO,text=True).strip(),
                      'sourceDateEpoch': 1234567890}
        # Their synthetic binaries intentionally use -buildvcs=false. Keep
        # that exception in this test process, for its owned toy paths only.
        # The production package/readback API never accepts this fixture role.
        def fixture_metadata(program, system, arch, source, kind):
            if system != 'linux' or arch not in ('amd64', 'arm64') or kind not in ('product', 'helper'):
                raise ValueError('unexpected native fixture target')
            suffix = (f'bin/packages/happy-{VERSION}-linux-{arch}/happy' if kind == 'product'
                      else f'bin/native-helper/happy-native-{VERSION}-linux-{arch}')
            if program != cls.root / suffix or source != cls.source:
                raise ValueError('unexpected native fixture path or source')
            compiler, settings, paths = build.read_go_metadata(program, system, arch)
            if paths != ['command-line-arguments'] or any(k.startswith('vcs') for k in settings):
                raise ValueError('expected unstamped toy fixture, not a production role')
            return compiler, settings

        override = patch.object(build, 'build_metadata', side_effect=fixture_metadata)
        override.start()
        cls.addClassCleanup(override.stop)
        def fixture_tracked_runtime_index(root, source, size):
            if root != cls.root or source != cls.source:
                raise ValueError('unexpected native fixture notice source')
            raw = (REPO / build.RUNTIME_NOTICE_ROOT / 'inventory.json').read_bytes()
            if len(raw) != size:
                raise ValueError('unexpected native fixture notice size')
            return raw
        override = patch.object(build, 'tracked_runtime_index', side_effect=fixture_tracked_runtime_index)
        override.start()
        cls.addClassCleanup(override.stop)
        for arch in ['amd64','arm64']:
            legacy_name = 'happy-' + VERSION + '-linux-' + arch
            directory = cls.packages / legacy_name
            # These are our own generated fixture members, not extraction of an
            # untrusted archive. No binary in this harness is ever executed.
            with tarfile.open(cls.packages / (legacy_name + '.tar.gz')) as archive:
                for member in archive.getmembers():
                    relative = member.name[len(legacy_name)+1:]
                    output = directory / relative
                    output.parent.mkdir(parents=True,exist_ok=True)
                    output.write_bytes(archive.extractfile(member).read())
                    if relative in ('happy-mcp-read-check.py', 'scripts/check-native-storage-layout.py'):
                        output.chmod(0o644)
            for kind in ['product','helper']:
                binary = directory / 'happy' if kind == 'product' else cls.root / ('bin/native-helper/happy-native-' + VERSION + '-linux-' + arch)
                binary.parent.mkdir(parents=True,exist_ok=True)
                if binary.exists():
                    binary.unlink()  # Our own placeholder, not a product artifact.
                command = ['sh','scripts/go.sh','build','-trimpath','-buildvcs=false','-o',str(binary),'./packaging/native/linux-systemd/internal/native/testdata/main.go']
                subprocess.run(command,cwd=REPO,env={**os.environ,**build.target_environment('linux',arch)},check=True)
                compiler,settings=build.build_metadata(binary,'linux',arch,cls.source,kind)
                record={'format':'happy-native-build-verification-v1','kind':kind,'scope':'compile-and-metadata-only',**cls.source,
                        'command':command,'environment':build.target_environment('linux',arch),'exit':0,'path':str(binary.resolve()),
                        'sha256':build.digest(binary),'size':binary.stat().st_size,'goVersion':compiler,'buildSettings':settings}
                path=build.record_path(cls.root,VERSION,arch,kind);path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(build.json_bytes(record))
            # Replace only fixture archives with their actually compiled toy input.
            with tarfile.open(cls.packages/(legacy_name+'.tar.gz'),'w:gz') as archive:
                archive.add(directory,arcname=legacy_name)
            inv=build.inventory(cls.root,VERSION,arch,cls.source)
            path=build.evidence_dir(cls.root,VERSION)/(arch+'-inventory.json');path.write_bytes(build.json_bytes(inv))
            build.build_bundle(path,cls.source,cls.packages/('happy-native-'+VERSION+'-linux-'+arch+'.tar.gz'))
        cls.names=sum(build.archive_names(VERSION),[])
        build.write_checksums(cls.root,VERSION)

    @classmethod
    def tearDownClass(cls):
        cls.temporary.cleanup()

    def test_exact_six_and_same_input_deterministic_native_bytes(self):
        checksums=verify.verify_checksums(self.packages,self.names,build.archive_names(VERSION)[1])
        self.assertEqual(set(checksums),set(self.names))
        for arch in ['amd64','arm64']:
            hashes=verify.verify_legacy(self.packages/('happy-'+VERSION+'-linux-'+arch+'.tar.gz'))
            manifest=verify.verify_native(self.root,VERSION,arch,self.source,hashes)
            self.assertRegex(manifest,r'^[0-9a-f]{64}$')

    def test_checksum_missing_extra_duplicate_or_changed_rejected(self):
        path=self.packages/'SHA256SUMS';original=path.read_bytes();lines=original.decode().splitlines()
        cases=[lines[:-1],lines+[lines[0].split('  ')[0]+'  stale.tar.gz'],lines+[lines[0]],['0'*64+'  '+lines[0].split('  ')[1]]+lines[1:]]
        try:
            for case in cases:
                with self.subTest(case=case[-1]):
                    path.write_text('\n'.join(case)+'\n')
                    with self.assertRaises(ValueError):verify.verify_checksums(self.packages,self.names,build.archive_names(VERSION)[1])
        finally:path.write_bytes(original)

    def test_native_wrong_source_binary_or_verification_evidence_rejected(self):
        path=build.evidence_dir(self.root,VERSION)/'amd64-inventory.json';original=path.read_bytes()
        hashes=verify.verify_legacy(self.packages/('happy-'+VERSION+'-linux-amd64.tar.gz'))
        try:
            for field in ['sourceTree','sha256','verificationSHA256']:
                data=json.loads(original);data['product'][field]='f'*(40 if field=='sourceTree' else 64);path.write_bytes(build.json_bytes(data))
                with self.subTest(field=field),self.assertRaises(ValueError):verify.verify_native(self.root,VERSION,'amd64',self.source,hashes)
            data=json.loads(original);data['compatibilityFiles']=[{'path':'compatibility/invented.json'}];path.write_bytes(build.json_bytes(data))
            with self.assertRaises(ValueError):verify.verify_native(self.root,VERSION,'amd64',self.source,hashes)
        finally:path.write_bytes(original)
        with self.assertRaises(ValueError):verify.verify_native(self.root,VERSION,'amd64',{**self.source,'sourceTree':'f'*40},hashes)
        with self.assertRaises(ValueError):verify.verify_native(self.root,VERSION,'amd64',self.source,{**hashes,'happy':'f'*64})
        proof=build.record_path(self.root,VERSION,'amd64','product');saved=proof.read_bytes()
        try:
            data=json.loads(saved);data['sourceTree']='f'*40;proof.write_bytes(build.json_bytes(data))
            with self.assertRaises(ValueError):verify.verify_native(self.root,VERSION,'amd64',self.source,hashes)
        finally:proof.write_bytes(saved)

    def test_extra_native_archive_bytes_rejected(self):
        archive=self.packages/('happy-native-'+VERSION+'-linux-amd64.tar.gz');saved=archive.read_bytes()
        hashes=verify.verify_legacy(self.packages/('happy-'+VERSION+'-linux-amd64.tar.gz'))
        try:
            archive.write_bytes(saved+b'not canonical trailing bytes')
            with self.assertRaises(ValueError):verify.verify_native(self.root,VERSION,'amd64',self.source,hashes)
        finally:archive.write_bytes(saved)

    def test_stale_archive_is_not_added_to_checksum_set(self):
        stale=self.packages/'happy-stale-linux-amd64.tar.gz';stale.write_bytes(b'old candidate')
        build.write_checksums(self.root,VERSION)
        self.assertNotIn(stale.name,(self.packages/'SHA256SUMS').read_text())
        self.assertEqual(stale.read_bytes(),b'old candidate')

    def test_old_version_labels_cannot_escape_native_evidence_directory(self):
        for version in ['..','.','v..1','x'*100]:
            path=build.evidence_dir(self.root,version)
            self.assertEqual(path.parent,self.root/'bin/packages/native-evidence')
            self.assertEqual(len(sum(build.archive_names(version),[])),6)


def fixture_bom(web):
    lock = json.loads((web / "package-lock.json").read_bytes())
    root = lock["packages"][""]
    names = sorted(root["dependencies"].keys() | root["devDependencies"].keys())
    deps = []
    for name in names:
        version = lock["packages"]["node_modules/" + name]["version"]
        deps.append({
            "type": "library", "name": name, "version": version,
            "bom-ref": name + "@" + version, "purl": "pkg:npm/" + quote(name, safe="/") + "@" + version,
        })
    root_ref = root["name"] + "@" + root["version"]
    return {
        "bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
        "serialNumber": "urn:uuid:01234567-89ab-4cde-8fab-0123456789ab",
        "metadata": {
            "timestamp": "2026-01-01T00:00:00Z",
            "component": {"name": "web", "version": root["version"], "bom-ref": root_ref, "purl": "pkg:npm/" + root_ref},
            "tools": [{"vendor": "npm", "name": "cli", "version": "11.19.1"}],
            "lifecycles": [{"phase": "build"}],
        },
        "components": deps,
        "dependencies": [{"ref": root_ref, "dependsOn": [x["bom-ref"] for x in deps]}]
        + [{"ref": c["bom-ref"], "dependsOn": []} for c in deps],
    }


class WebBuildSBOMTests(unittest.TestCase):
    def test_normalization_only_removes_volatile_time_and_nonce_and_labels_scope(self):
        a = fixture_bom(REPO / "web")
        b = copy.deepcopy(a)
        b["serialNumber"] = "urn:uuid:11234567-89ab-4cde-8fab-0123456789ab"
        b["metadata"]["timestamp"] = "2026-01-02T00:00:00Z"
        lock_bytes = (REPO / "web/package-lock.json").read_bytes()
        norm = sbom.normalized(a, lock_bytes)
        self.assertEqual(sbom.render(norm), sbom.render(sbom.normalized(b, lock_bytes)))
        for key in ("tools", "component", "lifecycles"):
            self.assertEqual(norm["metadata"][key], a["metadata"][key])
        self.assertEqual(norm["components"], a["components"])
        self.assertEqual(norm["dependencies"], a["dependencies"])
        self.assertIn("installed-frontend-build-dependencies", sbom.render(norm))
        self.assertIn(hashlib.sha256(lock_bytes).hexdigest(), sbom.render(norm))

    def test_missing_wrong_or_duplicate_vue_and_xterm_are_rejected(self):
        lock = (REPO / "web/package-lock.json").read_bytes()
        good = sbom.normalized(fixture_bom(REPO / "web"), lock)
        for name in ("vue", "@xterm/xterm"):
            for variant in ("missing", "version", "purl", "duplicate", "root-edge"):
                with self.subTest(name=name, variant=variant):
                    bom = copy.deepcopy(good)
                    row = next(c for c in bom["components"] if c["name"] == name)
                    if variant == "missing":
                        bom["components"].remove(row)
                    elif variant == "duplicate":
                        bom["components"].append(copy.deepcopy(row))
                    elif variant == "root-edge":
                        bom["dependencies"][0]["dependsOn"].remove(row["bom-ref"])
                    else:
                        row[variant] += "-wrong"
                    with self.assertRaises(ValueError):
                        sbom.validate(bom, lock)

    def test_lifecycle_and_internal_dependency_references_fail_closed(self):
        lock = (REPO / "web/package-lock.json").read_bytes()
        raw = fixture_bom(REPO / "web")
        good = sbom.normalized(raw, lock)
        for variant in ("missing-phase", "wrong-phase", "duplicate-phase",
                        "duplicate-node", "missing-node", "unknown-target"):
            with self.subTest(variant=variant):
                for original, validation in ((raw, sbom.normalized), (good, sbom.validate)):
                    bom = copy.deepcopy(original)
                    if variant == "missing-phase":
                        del bom["metadata"]["lifecycles"]
                    elif variant == "wrong-phase":
                        bom["metadata"]["lifecycles"] = [{"phase": "operations"}]
                    elif variant == "duplicate-phase":
                        bom["metadata"]["lifecycles"] *= 2
                    elif variant == "duplicate-node":
                        bom["dependencies"].append(copy.deepcopy(bom["dependencies"][-1]))
                    elif variant == "missing-node":
                        bom["dependencies"].pop()
                    else:
                        bom["dependencies"][-1]["dependsOn"] = ["unreported@1"]
                    with self.assertRaises(ValueError):
                        validation(bom, lock)

    def test_generator_refuses_missing_real_tree_before_npm(self):
        with tempfile.TemporaryDirectory() as tmp:
            web = pathlib.Path(tmp)
            for filename in ("package-lock.json", "package.json"):
                (web / filename).write_bytes((REPO / "web" / filename).read_bytes())
            with patch.object(subprocess, "check_output") as npm:
                with self.assertRaises(ValueError):
                    sbom.generate(web)
                npm.assert_not_called()


    def test_archive_reader_requires_real_scope_and_pinned_vue_and_xterm(self):
        lock = (REPO / "web/package-lock.json").read_bytes()
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            good = sbom.normalized(fixture_bom(REPO / "web"), lock)
            valid = make_legacy(root / "valid", sbom.render(good).encode()) / LEGACY[0]
            self.assertIn("web.cdx.json", verify.verify_legacy(valid))
            for name in ("vue", "@xterm/xterm"):
                bad = copy.deepcopy(good)
                bad["components"] = [row for row in bad["components"] if row["name"] != name]
                path = make_legacy(root / name.replace("/", "-"), sbom.render(bad).encode()) / LEGACY[0]
                with self.assertRaises(ValueError):
                    verify.verify_legacy(path)
            bad = copy.deepcopy(good)
            del bad["metadata"]["properties"]
            path = make_legacy(root / "scope", sbom.render(bad).encode()) / LEGACY[0]
            with self.assertRaises(ValueError):
                verify.verify_legacy(path)


if __name__=='__main__': unittest.main()
