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
import subprocess
import sys
import tarfile
import tempfile
import unittest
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


def make_legacy(root, web=None, guide_replacement=None):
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
        for name in OPERATOR_GUIDES:
            if guide_replacement is not False:
                members[name] = ((REPO / name).read_bytes() if not guide_replacement
                                 or name != guide_replacement[0] else guide_replacement[1])
        members.update({'licenses/'+name:b'license' for name in ['Vue-MIT.txt','ip2region-MIT.md','go-x-crypto-LICENSE.md','go-x-text-LICENSE.md','go-x-sys-LICENSE.md']})
        with tarfile.open(packages/archive_name,'w:gz') as archive:
            for name,data in members.items():
                member=tarfile.TarInfo(prefix+'/'+name);member.size=len(data);member.mode=0o755 if name=='happy' else 0o644;archive.addfile(member,io.BytesIO(data))
    (packages/'SHA256SUMS').write_text(''.join(hashlib.sha256((packages/name).read_bytes()).hexdigest()+'  '+name+'\n' for name in LEGACY))
    return packages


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


class NativeFixtureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory(prefix='task6-packages-')
        cls.root = pathlib.Path(cls.temporary.name)
        cls.packages = make_legacy(cls.root)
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
        checksums=verify.verify_checksums(self.packages,self.names)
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
                    with self.assertRaises(ValueError):verify.verify_checksums(self.packages,self.names)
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
