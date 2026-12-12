"""Offline product wiring checks: only synthetic output and metadata fixtures."""
from hashlib import sha256
import importlib.util
import json
from pathlib import Path
import tempfile
import tarfile
import shutil
import unittest
from unittest.mock import patch

SCRIPT = Path(__file__).with_name('build-managed-stcp-cohort.py')
spec = importlib.util.spec_from_file_location('cohort', SCRIPT)
cohort = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cohort)


class Cohort(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.dest = self.root / 'review'
        self.commit = 'b' * 40
        self.checkout = self.root / 'source'
        self.web = self.checkout / 'web/dist'
        self.web.parent.mkdir(parents=True)
        self.bad = ''
        self.calls = []
        self.tools = []
        source = SCRIPT.resolve().parents[1]
        shutil.copyfile(source / '.node-version', self.checkout / '.node-version')
        self.node = (self.checkout / '.node-version').read_text().strip()
        for filename in ('package.json', 'package-lock.json'):
            shutil.copyfile(source / 'web' / filename, self.web.parent / filename)
        self.lock = self.web.parent / 'package-lock.json'
        for name, entry in json.loads(self.lock.read_bytes())['packages'].items():
            if not name or entry.get('optional'):
                continue
            folder = self.web.parent / name
            folder.mkdir(parents=True, exist_ok=True)
            (folder / 'package.json').write_text(json.dumps({
                'name': name.split('node_modules/')[-1], 'version': entry['version']}))
        self.modules = self.web.parent / 'node_modules'
        (self.modules / 'vite/bin').mkdir()
        (self.modules / 'vite/bin/vite.js').write_text('fixture')
        (self.modules / '.bin').mkdir()
        (self.modules / '.bin/vite').symlink_to('../vite/bin/vite.js')

    def git(self, args, **kwargs):
        if args[0] == 'git':
            if 'status' in args:
                return b' M source' if self.bad == 'dirty' else b''
            return (self.commit + '\n' + 'c'*40 + '\n').encode()
        if args[0] in ('node', 'npm'):
            self.tools.append(args[0])
            self.assertEqual(args[-1], '--version')
            self.assertEqual(kwargs['cwd'], self.web.parent)
            if args[0] == 'node':
                return ('v' + ('0.0.0' if self.bad == 'node' else self.node) + '\n').encode()
            return b'11.19.0' if self.bad == 'npm' else b'11.19.1\n'
        self.assertEqual(args[:4], ['go', 'version', '-m', '-json'])
        path = Path(args[-1])
        arch = path.parent.name
        owner = path.name == 'happy'
        settings = {'GOOS':'linux', 'GOARCH':arch, 'CGO_ENABLED':'0', '-trimpath':'true',
                    '-tags':'happy_managed_stcp_' + ('owner' if owner else 'helper')}
        settings.update({'GOAMD64':'v1'} if arch == 'amd64' else {'GOARM64':'v8.0'})
        if owner:
            settings.update({'vcs':'git', 'vcs.revision':self.commit, 'vcs.modified':'false'})
        if arch == 'arm64':
            if self.bad == 'revision' and owner:
                settings['vcs.revision'] = 'a'*40
            if self.bad == 'tag':
                settings.pop('-tags')
            if self.bad == 'isa':
                settings['GOARM64'] = 'v8.2'
        info = {'Path':'happy.local/happy/cmd/'+path.name, 'GoVersion':'go1.27.4',
                'Settings':[{'Key': k, 'Value': v} for k,v in settings.items()]}
        return json.dumps(info).encode()

    def npm(self, args, **kwargs):
        self.assertEqual(args, ['npm', '--offline', 'run', 'build'])
        self.tools.append('build')
        if self.bad == 'lock-drift':
            self.lock.write_bytes(self.lock.read_bytes() + b' ')
        self.web.mkdir()
        (self.web/'index.html').write_text('owned')
        (self.web/'app.js').write_text('local UI')

    def build(self, archive, arch, dest, **kwargs):
        self.assertTrue(kwargs['stamp_owner'])
        self.calls.append(arch)
        dest.mkdir()
        files = {}
        for name in ('happy', 'happy-frp-managed-helper', 'FRP-LICENSE'):
            data = (arch + name).encode()
            (dest/name).write_bytes(data)
            files[name] = sha256(data).hexdigest()
        (dest/'managed-stcp.json').write_text(json.dumps({'files':files,'linux':arch}))
        if arch == 'arm64' and self.bad == 'web':
            (self.web/'app.js').write_text('changed')
        if arch == 'arm64' and self.bad == 'client':
            (dest.parent/'frpc-amd64.tar').write_bytes(b'changed')
        if arch == 'arm64' and self.bad == 'pair':
            (dest.parent/'amd64'/'happy').write_text('changed')

    def invoke(self, clients=None):
        with patch.object(cohort,'ROOT',self.checkout), patch.object(cohort,'build_pair',self.build), \
             patch.object(cohort.subprocess, 'check_output', self.git), patch.object(cohort.subprocess, 'run', self.npm):
            cohort.assemble(self.root/'pinned.zip', self.commit, self.dest, clients=clients)

    def test_client_only_payload_is_bound_to_the_same_arch_and_outside_approval(self):
        archives = []
        for arch in ('amd64', 'arm64'):
            archive = self.root / arch
            archive.write_bytes(arch.encode())
            archives.append(archive)
        def checked(arch, raw):
            self.assertEqual(arch.encode(), raw)
            return {'frpc': raw, 'frps': b'never-stage', 'LICENSE': b'notice'}
        with patch.dict(cohort.supplement, {'checked_members': checked}):
            self.invoke(archives)
        report = json.loads((self.dest/'cohort.json').read_bytes())
        self.assertEqual(report['format'], 'happy-managed-stcp-cohort-v2')
        for arch in ('amd64', 'arm64'):
            self.assertEqual({p.name for p in (self.dest/arch).iterdir()},
                             {'happy','happy-frp-managed-helper','FRP-LICENSE','managed-stcp.json'})
            name = 'frpc-' + arch + '.tar'
            payload = self.dest/name
            self.assertEqual(report['clientSupplements'][arch],
                             {'file':name,'sha256':sha256(payload.read_bytes()).hexdigest(),
                              'version':'0.72.0', 'frpcSHA256':sha256(arch.encode()).hexdigest()})
            with tarfile.open(payload) as tar:
                base = 'usr/local/libexec/happy/'
                self.assertEqual({e.name for e in tar if e.isfile()},
                    {base+'frpc',base+'frpc.sha256','usr/local/share/licenses/happy-frp/LICENSE'})
                self.assertEqual(tar.extractfile(base+'frpc').read(), arch.encode())

    def test_client_supplement_drift_during_native_build_withholds_both_arches(self):
        self.bad = 'client'
        archive = self.root / 'fixture'
        archive.write_bytes(b'fixture')
        with patch.dict(cohort.supplement, {'checked_members': lambda a, b: {'frpc': b, 'LICENSE': a.encode()}}):
            with self.assertRaisesRegex(ValueError, 'client supplement changed'):
                self.invoke([archive, archive])
        self.assertFalse(self.dest.exists())

    def test_client_pair_must_be_complete_and_verified_before_frontend(self):
        archive = self.root / 'bad'
        archive.write_bytes(b'unreviewed')
        for clients in ([archive], [archive,archive]):
            with self.assertRaises(ValueError):
                self.invoke(clients)
            self.assertFalse(self.tools)
            self.assertFalse(self.dest.exists())

    def test_two_architectures_identical_source_distinct_manifest_pins(self):
        self.invoke()
        report = json.loads((self.dest/'cohort.json').read_bytes())
        self.assertEqual(report['sourceCommit'],self.commit)
        self.assertEqual(report['format'],'happy-managed-stcp-cohort-v1')
        self.assertNotIn('clientSupplements', report)
        self.assertEqual(report['frontend'], {'node': self.node, 'npm': '11.19.1',
                         'lockSHA256':sha256(self.lock.read_bytes()).hexdigest()})
        self.assertEqual(self.tools, ['node', 'npm', 'build'])
        self.assertEqual(self.calls,['amd64','arm64'])
        for arch in self.calls:
            pin = sha256((self.dest/arch/'managed-stcp.json').read_bytes()).hexdigest()
            self.assertEqual(report['bundles'][arch],pin)
        self.assertNotEqual(report['bundles']['amd64'],report['bundles']['arm64'])

    def test_stamping_is_explicit_and_only_for_the_native_owner(self):
        vendor = self.root / 'vendor'
        vendor.mkdir()
        (vendor / 'LICENSE').write_text('fixture')
        def stage(archive, temp):
            return temp, vendor
        seen = []
        def record(args, **kwargs):
            self.assertEqual(kwargs['env']['GOPROXY'], 'off')
            self.assertEqual(kwargs['env']['CGO_ENABLED'], '0')
            if args[:2] == ['go', 'list']:
                return
            self.assertEqual(args[:2], ['go', 'build'])
            program = Path(args[args.index('-o') + 1])
            seen.append((program.name, args[4], args[5]))
            program.write_text(program.name)
        with patch.dict(cohort.build_pair.__globals__, {'stage':stage}), \
             patch.object(cohort.subprocess, 'check_output', return_value=b'go1.27.4'), \
             patch.object(cohort.subprocess, 'run', record):
            for stamp in (False, True):
                seen.clear()
                target = self.root / str(stamp)
                cohort.build_pair(self.root/'fixture.zip', 'arm64', target, stamp_owner=stamp)
                self.assertEqual(seen, [
                    ('happy-frp-managed-helper', '-buildvcs=false', '-tags=happy_managed_stcp_helper'),
                    ('happy', '-buildvcs=' + str(stamp).lower(), '-tags=happy_managed_stcp_owner'),
                ])
                self.assertEqual(len(cohort.bundle_pin(target, 'arm64')), 64)

    def test_wrong_runtime_before_build(self):
        for runtime in ('node', 'npm'):
            with self.subTest(runtime=runtime):
                self.bad = runtime
                with self.assertRaisesRegex(ValueError, runtime):
                    self.invoke()
                self.assertNotIn('build', self.tools)
                self.assertFalse(self.calls)

    def test_installed_version_drift_before_npm(self):
        for name in ('vite', '@babel/parser'):
            with self.subTest(name=name):
                path = self.modules / name / 'package.json'
                original = path.read_bytes()
                path.write_text(json.dumps({'name':name, 'version':'0.0.0'}))
                with self.assertRaisesRegex(ValueError, 'lock'):
                    self.invoke()
                path.write_bytes(original)
                self.assertFalse(self.tools)
                self.assertFalse(self.calls)

    def test_lock_drift_during_build_before_native_pair(self):
        self.bad = 'lock-drift'
        with self.assertRaisesRegex(ValueError, 'lock'):
            self.invoke()
        self.assertFalse(self.calls)

    def test_misdirected_vite_before_npm(self):
        link = self.modules / '.bin/vite'
        link.unlink()
        link.symlink_to('../vue/package.json')
        with self.assertRaisesRegex(ValueError, 'vite'):
            self.invoke()
        self.assertFalse(self.tools)

    def test_existing_frontend_is_never_replaced(self):
        self.web.mkdir()
        (self.web/'index.html').write_text('preserve')
        with self.assertRaises(ValueError):
            self.invoke()
        self.assertEqual((self.web/'index.html').read_text(),'preserve')
        self.assertFalse(self.calls)


for case in ('dirty','revision','tag','isa','web','pair'):
    def check(self, case=case):
        self.bad = case
        with self.assertRaises(ValueError):
            self.invoke()
        self.assertFalse(self.dest.exists())
    setattr(Cohort,'test_reject_'+case,check)

if __name__ == '__main__':
    unittest.main()
