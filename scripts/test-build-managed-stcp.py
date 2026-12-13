"""Offline review only: synthetic file headers, no executable is run."""
import hashlib
import importlib.util
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

SCRIPT = Path(__file__).with_name('build-managed-stcp.py').resolve()
spec = importlib.util.spec_from_file_location('managed', SCRIPT)
managed = importlib.util.module_from_spec(spec)
spec.loader.exec_module(managed)


def sha(data):
    return hashlib.sha256(data).hexdigest()


class OfflineInputs(unittest.TestCase):
    def test_module_policy_is_local_for_checks_and_both_pair_members(self):
        inherited = dict(GOPRIVATE='github.com', GONOPROXY='*', GONOSUMDB='*',
                         GOINSECURE='*', GOVCS='*:all', GOPROXY='direct',
                         GOSUMDB='sum.golang.org https://example.invalid', GOAUTH='netrc',
                         GOMODCACHE='/approved/go-modules')
        expected = dict(GOPRIVATE='', GONOPROXY='', GONOSUMDB='', GOINSECURE='',
                        GOVCS='*:off', GOPROXY='off', GOAUTH='off',
                        GOSUMDB='sum.golang.org file:///dev/null',
                        GOMODCACHE='/approved/go-modules')
        class EndOfBuild(Exception):
            pass

        def record(argv, **kw):
            self.assertEqual(argv[0], 'go')
            env = kw['env']
            self.assertEqual(env['GOARCH'], arch)
            self.assertEqual({k: env[k] for k in expected}, expected)
            calls.append(argv[1])
            if argv[1] == 'env':
                return b'go1.27.4'
            self.assertIn('-mod=readonly', argv)
            if argv[-1] == './cmd/happy':
                raise EndOfBuild

        with patch.dict(managed.os.environ, inherited), \
             patch.object(managed.tempfile, 'TemporaryDirectory') as tmp, \
             patch.object(managed, 'stage', return_value=(Path('helper'), Path('vendor'))), \
             patch.object(Path, 'mkdir'), patch.object(Path, 'chmod'), \
             patch.object(managed.subprocess, 'check_output', record), \
             patch.object(managed.subprocess, 'run', record):
            tmp.return_value.__enter__.return_value = 'stage'
            for arch in ('amd64', 'arm64'):
                for check in (True, False):
                    with self.subTest(arch=arch, check_inputs=check):
                        calls = []
                        if check:
                            with patch('builtins.print'):
                                managed.build_pair(Path('source.zip'), arch, None, check_inputs=True)
                        else:
                            with self.assertRaises(EndOfBuild):
                                managed.build_pair(Path('source.zip'), arch, None, stamp_owner=True)
                        self.assertEqual(calls, ['env', 'list'] + ([] if check else ['build', 'build']))
            self.assertEqual({k: managed.os.environ[k] for k in inherited}, inherited)


class Review(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name).resolve()
        self.bundle = self.base / 'kit'
        self.bundle.mkdir(mode=0o755)
        self.profile = self.base / 'profile'
        self.profile.mkdir(mode=0o700)
        self.helper = self.bundle / 'happy-frp-managed-helper'
        self.owner = self.bundle / 'happy'
        self.approval = self.profile / 'approved.json'
        self.certs = [sha(bytes([i])) for i in range(4)]
        self.prepare = ['--certificate-pins', ','.join(self.certs)]
        self.build('amd64')

    def build(self, arch):
        header = bytearray(64)
        header[:7] = b'\x7fELF\x02\x01\x01'
        header[16:20] = bytes([2, 0, 62 if arch == 'amd64' else 183, 0])
        for f in (self.owner, self.helper):
            f.write_bytes(header + f.name.encode())
            f.chmod(0o755)
        (self.bundle / 'FRP-LICENSE').write_bytes(b'fixture')
        (self.bundle / 'FRP-LICENSE').chmod(0o644)
        self.arch = arch
        self.refresh()

    def refresh(self):
        self.files = {f.name: sha(f.read_bytes()) for f in
                      (self.owner, self.helper, self.bundle / 'FRP-LICENSE')}
        self.manifest = self.bundle / 'managed-stcp.json'
        raw = json.dumps({'linux': self.arch, 'frp': managed.VERSION,
                          'sourceSHA256': managed.ZIP, 'patchSHA256': managed.PATCH,
                          'files': self.files}, sort_keys=True) + '\n'
        self.manifest.write_text(raw)
        self.manifest.chmod(0o644)
        self.pin = sha(raw.encode())

    def run_review(self, args, ok=False):
        p = subprocess.run([sys.executable, '-B', str(SCRIPT), 'review', '--bundle', str(self.bundle),
                            '--arch', self.arch, '--bundle-sha256', self.pin, *args],
                           capture_output=True, text=True, cwd=self.base,
                           env={'PATH': '', 'PYTHONDONTWRITEBYTECODE': '1'})
        self.assertNotIn('PRIVATE_FIXTURE', p.stdout + p.stderr)
        if not ok:
            self.assertNotEqual(p.returncode, 0)
            self.assertEqual(p.stdout, '')
            return
        self.assertEqual((p.returncode, p.stderr), (0, ''))
        return json.loads(p.stdout)

    def test_prepare_from_independently_reviewed_bundle_and_four_pins(self):
        for arch in ('amd64', 'arm64'):
            self.build(arch)
            result = self.run_review(self.prepare, True)
            pins = [self.files[self.helper.name], *self.certs]
            self.assertEqual(result, {'argument': '--frp-managed-stcp-prepare-pins=' + ','.join(pins)})
            self.assertEqual(list(self.profile.iterdir()), [])

    def test_review_matches_both_native_kits_and_offline_docker_pair(self):
        # Reuse the native exporter fixture: local temporary Git and synthetic
        # Buildx output; actual Docker-save, ELF and source-label readers.
        donor = runpy.run_path(str(SCRIPT.with_name('test-build-docker-native.py')))['NativeDistribution']()
        self.addCleanup(donor.doCleanups)
        donor.setUp()
        # Model a loadable header in the ordinary donor for the role swap below.
        native = Path(donor.products['amd64']['path'])
        native.write_bytes(self.owner.read_bytes() + b'ordinary')
        donor.products['amd64']['sha256'] = sha(native.read_bytes())
        donor.export()
        pair = (donor.root / 'bin/packages/happy-docker-v1/docker-pair.json').resolve()
        pair.chmod(0o644)
        payload = json.loads(pair.read_bytes())
        report = self.base / 'cohort.json'
        kits = {}
        for arch in ('amd64', 'arm64'):
            self.bundle = self.base / arch
            self.bundle.mkdir(mode=0o755)
            self.owner = self.bundle / 'happy'
            self.helper = self.bundle / managed.HELPER
            self.build(arch)
            kits[arch] = self.pin
        doc = dict(format='happy-managed-stcp-cohort-v1', sourceCommit=payload['source'],
                   sourceTree=payload['tree'], frontend={'node':'24.24.0','npm':'11.19.1',
                   'lockSHA256':'d'*64}, webSHA256='e'*64, bundles=kits)

        def options(data, repo='example/happy'):
            report.write_text(json.dumps(data))
            report.chmod(0o644)
            return ['--cohort-sha256', sha(report.read_bytes()), '--docker-pair', str(pair),
                    '--docker-pair-sha256', sha(pair.read_bytes()), '--repository', repo]

        for arch in kits:
            self.arch, self.bundle, self.pin = arch, self.base / arch, kits[arch]
            args = self.prepare + options(doc)
            self.assertEqual(self.run_review(args, True), self.run_review(self.prepare, True))
            self.run_review(args[:-2])
            self.run_review(args + ['--cohort-sha256', sha(report.read_bytes())])
        approval = self.plan_args(self.client_fixture())[:-2]
        v2 = dict(doc, format='happy-managed-stcp-cohort-v2', clientSupplements={
            a: {'file': 'frpc-' + a + '.tar', 'version': '0.72.0', 'sha256': '1'*64,
                'frpcSHA256': '2'*64} for a in kits})
        self.assertEqual(self.run_review(approval + options(v2), True), self.run_review(approval, True))
        self.run_review(approval[:-1] + ['f'*64] + options(v2))
        self.run_review(self.prepare + options(doc, 'example/wrong'))
        for change in (dict(sourceCommit='1'*40), dict(sourceTree='2'*40),
                       dict(bundles=dict(kits, arm64='f'*64)), dict(bundles={'arm64': self.pin})):
            self.run_review(self.prepare + options(dict(doc, **change)))
        args = self.prepare + options(doc)
        report.write_bytes(report.read_bytes() + b' ')
        self.run_review(args)
        args = self.prepare + options(doc)
        other = self.base / 'amd64/happy-frp-managed-helper'
        original = other.read_bytes()
        other.write_bytes(original + b'changed')
        self.run_review(args)
        other.write_bytes(original)
        # Even with an updated manifest pin the ordinary binary is not a helper.
        manifest = other.parent / 'managed-stcp.json'
        raw = manifest.read_bytes()
        wrong = json.loads(raw)
        other.write_bytes(native.read_bytes())
        wrong['files'][other.name] = sha(other.read_bytes())
        manifest.write_text(json.dumps(wrong))
        swapped = dict(doc, bundles=dict(kits, amd64=sha(manifest.read_bytes())))
        self.run_review(self.prepare + options(swapped))
        manifest.write_bytes(raw)
        other.write_bytes(original)
        args = self.prepare + options(doc)
        self.run_review(args, True)
        pair.with_name('happy-linux-amd64.tar').write_bytes(b'changed')
        self.run_review(args)
        self.run_review(self.prepare, True)  # independent native-only mode remains available

    def test_owner_cannot_double_as_helper_even_with_matching_pins(self):
        for arch in ('amd64', 'arm64'):
            with self.subTest(arch=arch):
                self.build(arch)
                self.helper.write_bytes(self.owner.read_bytes())
                self.refresh()
                self.run_review(self.prepare)

    def test_drift_and_cross_arch(self):
        self.arch = 'arm64'
        self.run_review(self.prepare)
        self.refresh()
        self.run_review(self.prepare)
        self.build('amd64')
        self.owner.write_bytes(b'changed')
        self.run_review(self.prepare)
        self.build('amd64')
        self.helper.chmod(0o777)
        self.run_review(self.prepare)

    def test_wrong_pin_and_foreign_license(self):
        self.pin = '0' * 64
        self.run_review(self.prepare)
        self.refresh()
        (self.bundle / 'FRP-LICENSE').write_bytes(b'changed')
        self.run_review(self.prepare)

    def test_no_aliases_or_unreviewed_siblings(self):
        extra = self.bundle / 'extra'
        extra.touch()
        self.run_review(self.prepare)
        extra.rename(self.base / 'saved')
        moved = self.helper.rename(self.base / 'moved')
        self.helper.symlink_to(moved)
        self.run_review(self.prepare)

    def test_invalid_certificate_roster(self):
        for pins in (self.certs[:3], [self.certs[1]] * 4, ['0'*64, *self.certs[1:]],
                     [self.files[self.helper.name], *self.certs[1:]]):
            self.run_review(['--certificate-pins', ','.join(pins)])

    def test_approval_must_match_both_pins_without_printing_private_content(self):
        body = self.client_fixture()
        self.approval.write_text(json.dumps(body))
        self.approval.chmod(0o600)
        digest = sha(self.approval.read_bytes())
        args = ['--profile', str(self.profile), '--approved-sha256', digest]
        before = self.approval.read_bytes()
        self.assertEqual(self.run_review(args, True),
                         {'argument': '--frp-managed-stcp-sha256=' + digest})
        self.assertEqual(before, self.approval.read_bytes())
        alias = self.base / 'redirect'
        alias.symlink_to(self.profile, target_is_directory=True)
        self.run_review(['--profile', str(alias), '--approved-sha256', digest])
        self.run_review(args + self.prepare)
        self.approval.chmod(0o644)
        self.run_review(args)
        self.approval.chmod(0o600)
        self.approval.write_text(json.dumps({**body, 'Helper': [4]*32}))
        self.run_review(args)
        self.run_review([*args[:-1], sha(self.approval.read_bytes())])

    def client_fixture(self):
        installation = bytes([3]*32)
        rows = []
        roster = hashlib.sha256(b'happy:frp:ordinary-authority-roster:v1\x00')
        for index, name in enumerate(('files', 'media')):
            route, service = [hashlib.sha256(installation + bytes([kind,index])).digest() for kind in (1,2)]
            leaf = bytes.fromhex(self.certs[2+index])
            roster.update(route + service + leaf)
            rows.append(dict(Name=name, Route=list(route), Service=list(service), Leaf=list(leaf)))
        names = b'\x00\x05files\x00\x05media'
        manifest = hashlib.sha256(b'happy:frp:ordinary-helper-manifest:v1\x00' + roster.digest() + names).digest()
        return dict(Version=1, Helper=list(bytes.fromhex(self.files[self.helper.name])),
                    Owner=[1]*32, Boot=[2]*32, Installation=list(installation), Manifest=list(manifest),
                    Port=18443, Cert='PRIVATE_FIXTURE', CA='PRIVATE_FIXTURE',
                    Token='PRIVATE_FIXTURE', Key='PRIVATE_FIXTURE', Routes=rows,
                    Retire=dict(Service=rows[1]['Service'], Request=[7]*32, Version=1))

    def plan_args(self, body):
        self.approval.write_text(json.dumps(body))
        self.approval.chmod(0o600)
        return ['--profile', str(self.profile), '--approved-sha256', sha(self.approval.read_bytes()),
                '--client-plan', ','.join(self.certs[2:])]

    def test_activation_requires_a_bound_pair_and_actual_retirement_target(self):
        body = self.client_fixture()
        for changed in [
                {'Routes': [], 'Retire': {}}, {'Routes': body['Routes'][:1]},
                {'Routes': body['Routes'][::-1]}, {'Manifest': [4]*32},
                {'Boot': [0]*32}, {'Owner': [True]*32}, {'Port': 65536},
                {'Retire': {**body['Retire'], 'Service': [9]*32}},
                {'Retire': {**body['Retire'], 'Request': [0]*32}},
                {'Retire': {**body['Retire'], 'Version': 1 << 64}}]:
            with self.subTest(field=next(iter(changed))):
                self.run_review(self.plan_args({**body, **changed})[:-2])

    def test_activation_preserves_manual_v1_roster_without_projecting_client_plan(self):
        body = self.client_fixture()
        rows = body['Routes']
        rows[0].update(Name='本机文件', Route=[72]*32, Service=[73]*32)
        body['Retire'].update(Version=2, Service=rows[0]['Service'])

        def seal():
            raw = b''.join(bytes(r[k]) for r in rows for k in ('Route', 'Service', 'Leaf'))
            roster = hashlib.sha256(b'happy:frp:ordinary-authority-roster:v1\x00' + raw).digest()
            names = b''.join(len(n).to_bytes(2, 'big') + n for n in
                             (r['Name'].encode('utf-8') for r in rows))
            body['Manifest'] = list(hashlib.sha256(
                b'happy:frp:ordinary-helper-manifest:v1\x00' + roster + names).digest())
            return self.plan_args(body)

        args = seal()
        self.assertEqual(self.run_review(args[:-2], True),
                         {'argument': '--frp-managed-stcp-sha256=' + args[3]})
        self.run_review(args)
        for key in ('Route', 'Service', 'Name', 'Leaf'):
            with self.subTest(field=key):
                old, rows[1][key] = rows[1][key], rows[0][key]
                self.run_review(seal()[:-2])
                rows[1][key] = old
        seal()
        body['Routes'] = [{k.lower(): v for k, v in row.items()} for row in rows]
        args = self.plan_args(body)
        self.run_review(args[:-2], True)
        self.run_review(args)

    def test_read_only_client_plan_keeps_original_order_when_target_is_b(self):
        body = self.client_fixture()
        for index in (1,0):
            body['Retire']['Service'] = body['Routes'][index]['Service']
            args = self.plan_args(body)
            before = self.approval.read_bytes()
            self.assertEqual(self.run_review(args, True), {
                'format':'happy-managed-stcp-client-plan-v1', 'relayIP':'127.0.0.1',
                'relayPort':18443, 'namedTLSHost':'', 'clients':[
                    {'slot':'a','roles':['connector','visitor'],'serviceName':'files',
                     'certificateSHA256':self.certs[2],'retirementTarget':index == 0},
                    {'slot':'b','roles':['connector-secondary','visitor-secondary'],'serviceName':'media',
                     'certificateSHA256':self.certs[3],'retirementTarget':index == 1}]})
            self.assertEqual(self.approval.read_bytes(), before)
            self.assertEqual(list(self.profile.iterdir()),[self.approval])

    def test_client_plan_refuses_changed_scope_or_unbound_roles(self):
        body = self.client_fixture()
        args = self.plan_args(body)
        self.run_review([*self.prepare, *args[-2:]])
        self.run_review([*args[:-1], ','.join(reversed(self.certs[2:]))])
        self.run_review([*args[:-1], self.certs[2]])
        self.run_review([*args, *args[-2:]])
        self.run_review([*args[:3], 'a'*64, *args[-2:]])
        for field, replacement in [('Port',True),('Port',1023),('Manifest',[2]*32),
                                   ('Installation',[2]*32),('Retire',{}),('Routes',None),
                                   ('Routes',list(reversed(body['Routes'])))]:
            self.run_review(self.plan_args({**body, field:replacement}))
        for field, replacement in [('Name','PRIVATE_FIXTURE'), ('Name','wrong'),('Name','files'),
                                   ('Leaf',[False]*32),('Route',[7]*32),('Service',[8]*32)]:
            altered = self.client_fixture()
            altered['Routes'][1][field] = replacement
            self.run_review(self.plan_args(altered))
        body['Retire']['Service'] = [9]*32
        self.run_review(self.plan_args(body))

    def test_review_rejects_wrong_release_even_if_bundle_file_digest_matches(self):
        for field in ('sourceSHA256', 'patchSHA256', 'frp'):
            self.refresh()
            data = json.loads(self.manifest.read_bytes())
            data[field] = 'changed'
            self.manifest.write_text(json.dumps(data))
            self.pin = sha(self.manifest.read_bytes())
            self.run_review(self.prepare)

    def test_fixed_private_profile_and_no_implicit_selection(self):
        self.run_review([])
        self.run_review(self.prepare + ['--bundle-sha256=' + self.pin])
        self.run_review(self.prepare + ['--profile', str(self.profile)])
        self.run_review(['--approved-sha256', self.pin])
        self.approval.write_text('PRIVATE_FIXTURE')
        self.approval.chmod(0o600)
        link = self.base / 'linked-profile'
        link.symlink_to(self.profile, target_is_directory=True)
        self.run_review(['--profile', str(link), '--approved-sha256', sha(self.approval.read_bytes())])

    def test_ambiguous_or_malformed_review(self):
        for raw in (b'PRIVATE_FIXTURE', b'{"Version":1,"Version":2,"Key":"PRIVATE_FIXTURE"}'):
            self.approval.write_bytes(raw)
            self.approval.chmod(0o600)
            self.run_review(['--profile', str(self.profile), '--approved-sha256', sha(raw)])


if __name__ == '__main__':
    unittest.main()
