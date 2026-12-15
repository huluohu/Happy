"""Offline product wiring checks: only synthetic output and metadata fixtures."""
from hashlib import sha256
import importlib.util
import json
import os
import stat
import subprocess
import sys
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


def fixture_program(path, arch):
    # Synthetic ELF headers exercise the same offline review gate as the CLI.
    header = bytearray(64)
    header[:7] = bytes([127, 69, 76, 70, 2, 1, 1])
    header[16:20] = bytes([2, 0, 62 if arch == 'amd64' else 183, 0])
    path.write_bytes(header + path.name.encode())
    path.chmod(0o755)


FIXTURE_DEPS = [('example.invalid/lib', 'v1.0.0', 'h1:original')]
FIXTURE_PIN = sha256(json.dumps(FIXTURE_DEPS, separators=(',', ':')).encode()).hexdigest()


class ProducerSelection(unittest.TestCase):
    def test_commit_tree_and_status_use_the_original_objects(self):
        commit, original, local = 'b'*40, 'c'*40, 'd'*40
        def read(args, **kwargs):
            self.assertEqual(args[0], 'git')
            canonical = '--no-replace-objects' in args
            if 'status' in args:
                return b' M app' if changed and canonical else b''
            self.assertIn('rev-parse', args)
            return (commit + '\n' + (original if canonical else local) + '\n').encode()

        with patch.object(cohort.subprocess, 'check_output', read):
            changed = False
            self.assertEqual(cohort.source(commit), original)
            changed = True
            with self.assertRaisesRegex(ValueError, 'clean checkout'):
                cohort.source(commit)

    def test_one_explicit_selection_reaches_assembly_unchanged(self):
        commit = 'a'*40
        with patch.object(cohort, 'assemble') as assemble:
            cohort.build_cli(['--source-commit=' + commit, '--output', 'new output',
                              '--frp-zip=local source.zip'])
            assemble.assert_called_once_with(Path('local source.zip'), commit, Path('new output'),
                                             clients=None, systemd_checker=False)
            assemble.reset_mock()
            cohort.build_cli(['--frpc-archives', 'first x', 'second y', '--frp-zip', 'a.zip',
                              '--output=package with spaces', '--source-commit', commit, '--systemd-checker'])
            assemble.assert_called_once_with(Path('a.zip'), commit, Path('package with spaces'),
                                             clients=[Path('first x'), Path('second y')], systemd_checker=True)

    def test_later_options_cannot_redirect_an_approved_build(self):
        from io import StringIO
        granted = ['--source-commit', 'a'*40, '--output=original directory', '--frp-zip', 'pinned.zip']
        for extra in (['--source-commit=' + 'b'*40], ['--output', 'other directory'],
                      ['--frp-zip=other.zip'],
                      ['--frpc-archives', 'a', 'b', '--frpc-archives', 'c', 'd']):
            for argv in (granted + extra, extra + granted):
                with self.subTest(argv=argv), patch.object(cohort, 'assemble') as assemble, \
                     patch('sys.stderr', StringIO()):
                    with self.assertRaises(SystemExit) as refused:
                        cohort.build_cli(argv)
                    self.assertEqual(refused.exception.code, 2)
                    assemble.assert_not_called()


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
            if 'cat-file' in args and args[-1] in (self.commit+':go.mod', self.commit+':go.sum'):
                self.assertIn('--no-replace-objects', args)
                self.assertEqual(kwargs['env']['GIT_NO_LAZY_FETCH'], '1')
                if args[-1].endswith(':go.mod'):
                    return (b'module happy.local/happy\nrequire (\n\texample.invalid/lib v1.0.0 // indirect\n'
                            b'\tgithub.com/go-filesystems/smb v0.22.0\n\tgithub.com/fclairamb/ftpserverlib v0.33.2\n)\n'
                            b'replace github.com/go-filesystems/smb v0.22.0 => ./third_party/smb\n'
                            b'replace github.com/fclairamb/ftpserverlib => ./third_party/ftpserverlib\n')
                return (b'example.invalid/lib v1.0.0 h1:original\nexample.invalid/lib v0.9.0 h1:old\n'
                        b'github.com/go-filesystems/smb v0.22.0 h1:stock\n')
            if 'cat-file' in args:
                self.assertIn('--no-replace-objects', args)
                self.assertEqual(args[-2:], ['blob', self.commit + ':scripts/build-managed-stcp.py'])
                return (self.checkout/'scripts/build-managed-stcp.py').read_bytes() + (
                    b'different' if self.bad == 'tracked' else b'')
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
        info = {'Path':'happy.local/happy/cmd/'+path.name, 'GoVersion':'go1.27.5',
                'Settings':[{'Key': k, 'Value': v} for k,v in settings.items()]}
        if owner:
            dep = dict(zip(('Path', 'Version', 'Sum'), FIXTURE_DEPS[0]))
            smb = dict(Path='github.com/go-filesystems/smb', Version='v0.22.0',
                       Replace=dict(Path='./third_party/smb', Version='(devel)'))
            ftp = dict(Path='github.com/fclairamb/ftpserverlib', Version='v0.33.2',
                       Replace=dict(Path='./third_party/ftpserverlib', Version='(devel)'))
            info['Deps'] = [ftp, dep, smb] if arch == 'amd64' else [smb, dep, ftp]
            if arch == 'arm64':
                if self.bad == 'owner-sum':
                    dep['Sum'] = 'h1:wrong'
                if self.bad == 'owner-old':
                    dep.update(Version='v0.9.0', Sum='h1:old')
                if self.bad == 'owner-stock':
                    del smb['Replace']
                    smb['Sum'] = 'h1:stock'
                if self.bad == 'owner-local':
                    ftp['Replace']['Path'] = '../other'
                if self.bad == 'owner-other':
                    del dep['Sum']
                    dep['Replace'] = smb['Replace']
                if self.bad == 'owner-duplicate':
                    info['Deps'].append(ftp)
                if self.bad == 'owner-no-deps':
                    del info['Deps']
        else:
            mod, version = cohort.pair['MODULE'], cohort.pair['VERSION']
            frp = {'Path': mod, 'Version': version,
                   'Replace': {'Path': f'../{mod}@{version}', 'Version': '(devel)'}}
            dep = dict(zip(('Path', 'Version', 'Sum'), FIXTURE_DEPS[0]))
            info['Main'] = {'Path': 'happy.local/happy', 'Version': '(devel)'}
            info['Deps'] = [frp, dep] if arch == 'amd64' else [dep, frp]
            if arch == 'arm64':
                if self.bad == 'frp-version':
                    frp['Version'] = 'v0.71.0'
                if self.bad == 'unpatched':
                    del frp['Replace']
                if self.bad == 'different-tree':
                    frp['Replace']['Path'] = '../stock'
                if self.bad == 'dep-drift':
                    dep['Sum'] = 'h1:changed'
                if self.bad == 'extra-replace':
                    dep['Replace'] = {'Path': '../other'}
                if self.bad == 'duplicate-frp':
                    info['Deps'].append(frp)
                if self.bad == 'missing-deps':
                    del info['Deps']
        if self.bad == 'during-inspect' and not owner:
            # Both hashes now match, but not the owner image already inspected.
            manifest = path.parent / 'managed-stcp.json'
            record = json.loads(manifest.read_bytes())
            program = path.parent / 'happy'
            program.write_bytes(program.read_bytes() + b'changed')
            record['files']['happy'] = sha256(program.read_bytes()).hexdigest()
            manifest.write_text(json.dumps(record))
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
        dest.mkdir(mode=0o755)
        files = {}
        for name in ('happy', 'happy-frp-managed-helper', 'FRP-LICENSE'):
            path = dest / name
            if name == 'FRP-LICENSE':
                path.write_bytes(b'license fixture')
                path.chmod(0o644)
            else:
                fixture_program(path, arch)
            files[name] = sha256(path.read_bytes()).hexdigest()
        record = {'files': files, 'linux': arch, 'frp': cohort.pair['VERSION'],
                  'sourceSHA256': cohort.pair['ZIP'], 'patchSHA256': cohort.pair['PATCH']}
        if arch == 'arm64' and self.bad == 'wrong-source':
            record['sourceSHA256'] = 'b' * 64
        (dest/'managed-stcp.json').write_text(json.dumps(record))
        (dest/'managed-stcp.json').chmod(0o644)
        if arch == 'arm64' and self.bad == 'web':
            (self.web/'app.js').write_text('changed')
        if arch == 'arm64' and self.bad == 'client':
            (dest.parent/'frpc-amd64.tar').write_bytes(b'changed')
        if arch == 'arm64' and self.bad == 'pair':
            (dest.parent/'amd64'/'happy').write_text('changed')

        if arch == 'arm64' and self.bad == 'checker':
            (dest.parent/'build-managed-stcp.py').write_bytes(b'changed')

    def test_exact_tracked_helper_projection_for_both_targets(self):
        import hashlib
        folders = ('internal/frpingress', 'cmd/happy-frp-managed-helper')
        for name in folders:
            (self.checkout / name).mkdir(parents=True)
            (self.checkout / name / 'main.go').write_bytes(b'package example\n')
        data = b'package example\n'
        object_id = hashlib.sha1(b'blob 16\0' + data).hexdigest()
        def inputs(argv, **kw):
            if argv[0] == 'go':
                self.assertEqual(argv, ['go', 'env', 'GOVERSION'])
                return b'go1.27.5'
            self.assertEqual(argv, ['git', '--no-optional-locks', '--no-replace-objects',
                                    'ls-tree', '-rz', self.commit, '--', *folders])
            self.assertEqual(kw['cwd'], self.checkout)
            return b''.join(f'100644 blob {object_id}\t{name}/main.go\0'.encode()
                            for name in folders)

        def stage(archive, work):
            calls.append('copy')
            target = work / 'helper'
            for name in folders:
                shutil.copytree(self.checkout / name, target / name)
            copied = target / folders[0] / 'main.go'
            if drift == 'changed-copy':
                copied.write_bytes(b'package different\n')
            if drift == 'extra-copy':
                (copied.parent / 'extra.go').write_bytes(data)
            if drift == 'changed-checkout':
                source.write_bytes(b'package other\n')
            return target, work

        source = self.checkout / folders[0] / 'main.go'
        local = source.parent / 'local.go'
        with patch.dict(cohort.build_pair.__globals__, {'ROOT':self.checkout, 'stage':stage}), \
             patch.object(cohort.subprocess, 'check_output', inputs), \
             patch.object(cohort.subprocess, 'run') as listing, patch('builtins.print'):
            for arch in ('amd64', 'arm64'):
                for drift in ('', 'extra', 'changed', 'missing', 'changed-copy',
                              'extra-copy', 'changed-checkout'):
                    with self.subTest(arch=arch, drift=drift):
                        source.write_bytes(data)
                        local.unlink(missing_ok=True)
                        if drift == 'extra':
                            local.write_bytes(data)
                        if drift == 'changed':
                            source.write_bytes(b'package another\n')
                        if drift == 'missing':
                            source.unlink()
                        calls = []
                        listing.reset_mock()
                        def invoke():
                            cohort.build_pair(self.root/'fixture.zip', arch, None, check_inputs=True,
                                              stamp_owner=True, source_commit=self.commit)
                        if not drift:
                            invoke()
                            self.assertEqual(listing.call_count, 1)
                            self.assertEqual(listing.call_args.args[0][:2], ['go', 'list'])
                        else:
                            with self.assertRaisesRegex(ValueError, 'helper source'):
                                invoke()
                            listing.assert_not_called()
                        self.assertEqual(calls, [] if drift in ('extra', 'changed', 'missing') else ['copy'])

    def invoke(self, clients=None, checker=False, single=None):
        def checked(*args, **kwargs):
            self.assertEqual(kwargs.get('source_commit'), self.commit)
            self.build(*args, **kwargs)
        with patch.object(cohort, 'HELPER_DEPS_SHA256', FIXTURE_PIN, create=True), \
             patch.object(cohort,'ROOT',self.checkout), patch.object(cohort,'build_pair',checked), \
             patch.object(cohort.subprocess, 'check_output', self.git), patch.object(cohort.subprocess, 'run', self.npm):
            if single:
                return cohort.single_cli(['--arch', single, '--source-commit', self.commit,
                    '--frp-zip', str(self.root/'pinned.zip'), '--output', str(self.dest)] +
                    (['--frpc-archive', str(clients[0])] if clients else []))
            cohort.assemble(self.root/'pinned.zip', self.commit, self.dest, clients=clients, systemd_checker=checker)

    @unittest.skipUnless(sys.platform == 'linux', 'requires Linux renameat2')
    def test_single_manual_kit_is_not_a_service_cohort(self):
        from io import StringIO
        self.stage_script()
        self.invoke(single='amd64')
        self.assertEqual(self.calls, ['amd64'])
        self.assertEqual(set(os.listdir(self.dest)), {'amd64', 'cohort.json', 'build-managed-stcp.py'})
        pin = cohort.digest(self.dest/'cohort.json')
        args = ['--directory', str(self.dest), '--source-commit', self.commit, '--cohort-sha256', pin]
        cli = [sys.executable, '-I', '-B', '-S', str(SCRIPT), 'verify-single', *args, '--arch', 'amd64']
        subprocess.run(cli, check=True, capture_output=True)
        self.assertEqual(subprocess.run(cli[:-1] + ['arm64'], capture_output=True).returncode, 2)
        manifest = self.dest/'amd64/managed-stcp.json'
        pins = ','.join(c*64 for c in 'abcd')
        review = subprocess.run([sys.executable, '-I', '-B', '-S', str(SCRIPT.with_name('build-managed-stcp.py')),
                                 'review', '--bundle', str(manifest.parent), '--arch', 'amd64',
                                 '--bundle-sha256', cohort.digest(manifest), '--certificate-pins', pins],
                                check=True, capture_output=True)
        helper = cohort.digest(manifest.parent/'happy-frp-managed-helper')
        self.assertEqual(json.loads(review.stdout), {'argument': '--frp-managed-stcp-prepare-pins='+helper+','+pins})
        with self.assertRaises(ValueError):
            cohort.verify_service(self.dest, self.commit, pin)
        for extra in (['--arch','arm64'], ['--arch','amd64','--arch','arm64'],
                      ['--arch','amd64','--cohort-sha256','d'*64]):
            with self.subTest(extra=extra), patch('sys.stderr', StringIO()), self.assertRaises(SystemExit):
                cohort.single_cli(args + extra, verify=True)
        args[-1] = 'e'*64
        with patch('sys.stderr', StringIO()), self.assertRaises(SystemExit):
            cohort.single_cli(args + ['--arch','amd64'], verify=True)

    @unittest.skipUnless(sys.platform == 'linux', 'requires Linux renameat2')
    def test_single_client_requires_exact_release_and_matches_separate_tar(self):
        from io import StringIO
        self.stage_script()
        path = self.root/'archive'
        path.write_bytes(b'arm64')
        def checked(arch, raw):
            self.assertEqual(arch.encode(), raw)
            return {'frpc': raw, 'frps': b'not included', 'LICENSE': b'notice'}
        with patch.dict(cohort.supplement, {'checked_members': checked, 'PINS':{'arm64':(cohort.digest(path),)}}):
            self.invoke([path], single='arm64')
            self.assertEqual(self.calls, ['arm64'])
            args = ['--directory', str(self.dest), '--source-commit', self.commit,
                    '--cohort-sha256', cohort.digest(self.dest/'cohort.json'), '--arch','arm64']
            client = ['--frpc-archive',str(path),'--frpc-archive-sha256',cohort.digest(path)]
            cohort.single_cli(args + client, verify=True)
            for bad in ([], client[:2], client[:-1]+['e'*64]):
                with self.subTest(bad=bad), patch('sys.stderr', StringIO()), self.assertRaises(SystemExit):
                    cohort.single_cli(args + bad, verify=True)
            payload = self.dest/'frpc-arm64.tar'
            with tarfile.open(payload) as tar:
                self.assertFalse(any(e.name.endswith('/frps') for e in tar))
            payload.write_bytes(b'changed')
            with patch('sys.stderr', StringIO()), self.assertRaises(SystemExit):
                cohort.single_cli(args + client, verify=True)

    @unittest.skipUnless(sys.platform == 'linux', 'requires Linux renameat2')
    def test_single_preserves_all_build_gates(self):
        from io import StringIO
        self.stage_script()
        for self.bad in ('dirty', 'revision', 'tag', 'isa', 'web', 'wrong-source', 'during-inspect',
                         'unpatched', 'dep-drift', 'owner-sum', 'checker'):
            with self.subTest(reason=self.bad), patch('sys.stderr', StringIO()), self.assertRaises(SystemExit):
                self.invoke(single='arm64')
            self.assertFalse(self.dest.exists())
            if self.web.exists():
                shutil.rmtree(self.web)

    @unittest.skipUnless(sys.platform == 'linux', 'requires Linux renameat2')
    def test_manual_single_binds_arguments_without_executing_or_requiring_a_service(self):
        import runpy
        from contextlib import redirect_stdout
        from io import StringIO
        # Reuse the exact two-slot roster fixture, not a parser stub.
        owner = runpy.run_path(str(SCRIPT.with_name('test-build-managed-stcp.py')))['Review']()
        self.addCleanup(owner.doCleanups)
        owner.setUp()
        self.stage_script()
        self.invoke(single='amd64')
        data = self.root/'private data'
        data.mkdir(mode=0o700)
        marker = data/cohort.pair['IDENTITY_FILE']
        marker.write_bytes(cohort.pair['IDENTITY_MARKER'])
        for key in ('state.json','management-ca.pem','management-tls.json','password-policy.json'):
            (data/key).write_bytes(b'PRIVATE_FIXTURE')
            (data/key).chmod(0o600)
        for key in ('ca.crt','server.crt','a.crt','b.crt','server.key','token'):
            (owner.profile/key).write_bytes(b'PRIVATE_FIXTURE')
            (owner.profile/key).chmod(0o600)
        args = ['--arch','amd64','--source-commit',self.commit,'--directory',str(self.dest),
                '--cohort-sha256',cohort.digest(self.dest/'cohort.json'),'--data',str(data)]
        prep = ['--profile',str(owner.profile),*owner.prepare]
        def check(argv, valid=False):
            with patch('sys.stderr',StringIO()), redirect_stdout(StringIO()) as out, \
                 patch.object(cohort.subprocess,'Popen',side_effect=AssertionError):
                if not valid:
                    with self.assertRaises(SystemExit):
                        cohort.single_cli(argv, plan=True)
                    self.assertEqual(out.getvalue(),'')
                    return
                cohort.single_cli(argv, plan=True)
                self.assertNotIn('PRIVATE_FIXTURE',out.getvalue())
                self.assertNotIn('server.key',out.getvalue())
                return json.loads(out.getvalue())
        paths = {name:self.root/name for name in ('UNIT','STATE','KIT')}
        with patch.dict(cohort.pair, {'service_account':lambda: ('amd64',1000,1000)}), \
             patch.dict(cohort.pair['require_manual_host'].__globals__,paths):
            marker.chmod(0o600)
            result = check(args+prep,True)
            main = str(self.dest/'amd64/happy')
            common = ['--listen=127.0.0.1:16666','--data='+str(data)]
            self.assertEqual(result['tlsCheck'],[main,'management-tls-check',*common])
            self.assertEqual(result['mode'],'prepare')
            self.assertEqual(result['status'],'review-only')
            self.assertEqual(result['owner'][:3],[main,*common])
            self.assertIn('--management-trust-ca',result['owner'])
            self.assertIn('--frp-managed-stcp-dir='+str(owner.profile),result['owner'])
            self.assertTrue(result['owner'][-1].startswith('--frp-managed-stcp-prepare-pins='))
            for path in (marker,data/'management-tls.json',owner.profile/'server.key'):
                path.chmod(0o644)
                check(args+prep)
                path.chmod(0o600)
            for path in (paths['KIT'],data/'state.json.identity-pending'):
                path.touch()
                check(args+prep)
                path.unlink()
            marker.unlink()
            check(args+prep)
            marker.write_bytes(cohort.pair['IDENTITY_MARKER'])
            marker.chmod(0o600)
            alias = self.root/'alias'
            alias.symlink_to(owner.profile)
            check(args+['--profile',str(alias),*owner.prepare])
            check(args+['--profile',str(data),*owner.prepare])
            check(args+prep+['--client-plan',','.join(owner.certs[2:])])
            check(['--arch','arm64',*args[2:]]+prep)
            check([*args[:7],'f'*64,*args[8:]]+prep)
            raw = owner.client_fixture()
            initial = owner.plan_args(raw)
            before = owner.approval.read_bytes()
            result = check(args+initial,True)
            self.assertEqual(result['mode'],'initial')
            self.assertEqual(result['owner'][-1],'--frp-managed-stcp-sha256='+cohort.digest(owner.approval))
            self.assertEqual(owner.approval.read_bytes(),before)
            check(args+prep)
            check(args+initial[:-2])
            check(args+initial[:-1]+[','.join(reversed(owner.certs[2:]))])
            check(args+initial+['--resume-ledger-sha256','d'*64])
            check(args+owner.plan_args(dict(raw,Port=16666)))
            check(args+initial)
            check(args+owner.plan_args(dict(raw,Helper=[123]*32)))
            initial=owner.plan_args(raw)
            owner.ledger_fixture(None)
            check(args+initial)
            owner.ledger_fixture()
            check(args+initial)

    def stage_script(self):
        (self.checkout/'scripts').mkdir()
        data = SCRIPT.with_name('build-managed-stcp.py').read_bytes()
        (self.checkout/'scripts/build-managed-stcp.py').write_bytes(data)
        return data

    @unittest.skipUnless(sys.platform == 'linux', 'requires Linux renameat2')
    def test_published_cohort_preserves_late_empty_target(self):
        self.stage_script()
        original = Path.is_symlink
        competitor = []
        def late(path):
            result = original(path)
            if path == self.dest and len(self.calls) == 2 and not competitor:
                # Occupy the destination only after the final freshness check.
                path.mkdir()
                competitor.append(path.stat())
            return result
        with patch.object(Path, 'is_symlink', late), self.assertRaises(FileExistsError):
            self.invoke(checker=True)
        self.assertEqual(len(competitor), 1)
        self.assertTrue(os.path.samestat(competitor[0], self.dest.stat()))
        self.assertEqual(list(self.dest.iterdir()), [])

    @unittest.skipUnless(sys.platform == 'linux', 'requires Linux renameat2')
    def test_no_rename_fallback_without_libc_support(self):
        with patch('ctypes.CDLL', return_value=object()), self.assertRaisesRegex(ValueError, 'renameat2'):
            self.invoke()
        self.assertEqual(self.calls, [])
        self.assertFalse(self.dest.exists())

    def test_non_linux_keeps_only_legacy_publication(self):
        with patch.object(sys, 'platform', 'darwin'):
            self.assertIs(cohort.pair['native_publisher'](), Path.rename)
            with self.assertRaisesRegex(ValueError, 'Linux'):
                self.invoke(checker=True)
        self.assertFalse(self.dest.exists())
        self.assertEqual(self.calls, [])

    @unittest.skipUnless(sys.platform == 'linux', 'requires Linux renameat2')
    def test_same_source_systemd_export_roundtrips_through_real_checker(self):
        data = self.stage_script()
        previous = os.umask(0o002)
        try:
            self.invoke(checker=True)
        finally:
            os.umask(previous)
        receipt = self.dest/'cohort.json'
        report = json.loads(receipt.read_bytes())
        self.assertEqual(report['format'], 'happy-managed-stcp-cohort-v3')
        self.assertNotIn('clientSupplements', report)
        self.assertEqual(report['systemdChecker'], dict(file='build-managed-stcp.py',
                                                      sha256=sha256(data).hexdigest()))
        self.assertEqual(stat.S_IMODE(self.dest.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(receipt.stat().st_mode), 0o600)
        output = self.dest/'build-managed-stcp.py'
        self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o644)
        self.assertEqual(output.read_bytes(), data)
        for arch in cohort.ARCHES:
            self.assertEqual(cohort.bundle_pin(self.dest/arch, arch), report['bundles'][arch])
        with cohort.pair['reviewed_directory'](self.dest) as fd:
            cohort.pair['check_systemd_export'](fd, report['systemdChecker'])
            output.write_bytes(data + b'changed')
            with self.assertRaises(ValueError):
                cohort.pair['check_systemd_export'](fd, report['systemdChecker'])
            with self.assertRaises(ValueError):
                cohort.pair['check_systemd_export'](fd, dict(file=output.name,
                                                           sha256=sha256(output.read_bytes()).hexdigest()))

    @unittest.skipUnless(sys.platform == 'linux', 'requires Linux renameat2')
    def test_rejects_untracked_checker_substitution_before_build(self):
        self.stage_script()
        self.bad = 'tracked'
        with self.assertRaises(ValueError):
            self.invoke(checker=True)
        self.assertEqual(self.calls, [])
        self.assertFalse(self.dest.exists())

    @unittest.skipUnless(sys.platform == 'linux', 'requires Linux renameat2')
    def test_rechecks_checker_after_build(self):
        self.stage_script()
        self.bad = 'checker'
        with self.assertRaises(ValueError):
            self.invoke(checker=True)
        self.assertEqual(self.calls, ['amd64', 'arm64'])
        self.assertFalse(self.dest.exists())

    @unittest.skipUnless(sys.platform == 'linux', 'requires Linux renameat2')
    def test_standalone_review_requires_exact_requested_supplements(self):
        self.stage_script()
        inputs = []
        for arch in cohort.ARCHES:
            path = self.root / arch
            path.write_bytes(arch.encode())
            inputs.append(path)
        pins = [sha256(path.read_bytes()).hexdigest() for path in inputs]
        def verified(arch, raw):
            self.assertEqual(raw, arch.encode())
            return {'frpc': raw, 'frps': b'server', 'LICENSE': b'notice'}
        with patch.dict(cohort.supplement, {'checked_members': verified}):
            previous = os.umask(0o002)
            try:
                self.invoke(inputs, checker=True)
            finally:
                os.umask(previous)
            receipt = self.dest/'cohort.json'
            pin = sha256(receipt.read_bytes()).hexdigest()
            def review(archives=inputs, approved=pins, digest=pin):
                return cohort.verify_service(self.dest, self.commit, digest, archives, approved)
            with patch.object(cohort.subprocess, 'run', side_effect=AssertionError), \
                 patch.object(cohort.subprocess, 'check_output', side_effect=AssertionError):
                self.assertIsNone(review())
                for archives, approved in ((None, None), (inputs, None), (None, pins),
                                           (inputs[::-1], pins), (inputs, pins[::-1])):
                    with self.assertRaises(ValueError):
                        review(archives, approved)
                target = self.dest/'frpc-arm64.tar'
                self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o600)
                target.write_bytes((self.dest/'frpc-amd64.tar').read_bytes())
                with self.assertRaises(ValueError):
                    review()
                # Even an updated receipt cannot substitute a role or architecture.
                report = json.loads(receipt.read_bytes())
                report['clientSupplements']['arm64']['sha256'] = sha256(target.read_bytes()).hexdigest()
                receipt.write_text(json.dumps(report))
                with self.assertRaises(ValueError):
                    review(digest=sha256(receipt.read_bytes()).hexdigest())

    @unittest.skipUnless(sys.platform == 'linux', 'requires Linux renameat2')
    def test_standalone_review_without_supplements(self):
        self.stage_script()
        self.invoke(checker=True)
        pin = sha256((self.dest/'cohort.json').read_bytes()).hexdigest()
        self.assertIsNone(cohort.verify_service(self.dest, self.commit, pin))
        with self.assertRaises(ValueError):
            cohort.verify_service(self.dest, '3'*40, pin)
        with self.assertRaises(ValueError):
            cohort.verify_service(self.dest, self.commit, '4'*64)
        with self.assertRaises(ValueError):
            cohort.verify_service(self.dest, self.commit, pin, [self.root]*2, ['5'*64]*2)
        extra = self.dest/'frpc-arm64.tar'
        extra.write_bytes(b'not selected')
        with self.assertRaises(ValueError):
            cohort.verify_service(self.dest, self.commit, pin)
        extra.unlink()
        helper = self.dest/'arm64/happy-frp-managed-helper'
        helper.write_bytes(helper.read_bytes() + b'changed')
        with self.assertRaises(ValueError):
            cohort.verify_service(self.dest, self.commit, pin)

    @unittest.skipUnless(sys.platform == 'linux', 'requires Linux renameat2')
    def test_stage_service_reopens_exact_checker_and_only_selected_arch(self):
        from io import StringIO
        checker = self.stage_script()
        self.invoke(checker=True)
        raw = (self.dest/'cohort.json').read_bytes()
        pin = sha256(raw).hexdigest()
        report = json.loads(raw)
        for arch in cohort.ARCHES:
            output = self.root/('install-' + arch)
            argv = ['--source-commit', self.commit, '--directory', str(self.dest), '--cohort-sha256', pin,
                    '--arch', arch, '--output', str(output)]
            with patch('sys.stdout', StringIO()), patch('sys.stderr', StringIO()), \
                 patch.object(cohort.subprocess, 'run', side_effect=AssertionError), \
                 patch.object(cohort.subprocess, 'check_output', side_effect=AssertionError):
                with self.assertRaises(SystemExit):
                    cohort.verify_cli(argv + ['--arch', arch], staging=True)
                with self.assertRaises(SystemExit):
                    cohort.verify_cli(argv + ['--frpc-sha256', '9'*64], staging=True)
                self.assertFalse(output.exists())
                cohort.verify_cli(argv, staging=True)
            kit = output/'happy-managed-stcp'
            self.assertEqual({p.name for p in output.iterdir()}, {'handoff.json', kit.name})
            self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o700)
            self.assertEqual({p.name for p in kit.iterdir()}, {arch, 'build-managed-stcp.py'})
            self.assertEqual((kit/'build-managed-stcp.py').read_bytes(), checker)
            self.assertEqual(cohort.bundle_pin(kit/arch, arch), report['bundles'][arch])
            self.assertEqual(json.loads((output/'handoff.json').read_bytes()), {
                'format': 'happy-managed-stcp-handoff-v1', 'sourceCommit': self.commit, 'linux': arch,
                'cohortSHA256': pin, 'bundleSHA256': report['bundles'][arch],
                'scriptSHA256': sha256(checker).hexdigest()})
            for path in (kit/arch).iterdir():
                self.assertEqual(path.read_bytes(), (self.dest/arch/path.name).read_bytes())
                self.assertFalse(path.samefile(self.dest/arch/path.name))

    @unittest.skipUnless(sys.platform == 'linux', 'requires Linux renameat2')
    def test_stage_service_requires_explicit_matching_client(self):
        self.stage_script()
        archives = [self.root/arch for arch in cohort.ARCHES]
        for path in archives:
            path.write_bytes(path.name.encode())
        pins = [sha256(path.read_bytes()).hexdigest() for path in archives]
        def checked(arch, raw):
            self.assertEqual(arch.encode(), raw)
            return {'frpc': raw, 'frps': b'not-client', 'LICENSE': b'notice'}
        with patch.dict(cohort.supplement, {'checked_members': checked}), \
             patch.dict(cohort.pair['CLIENT_PINS'], dict(zip(cohort.ARCHES, pins))):
            self.invoke(archives, checker=True)
            pin = sha256((self.dest/'cohort.json').read_bytes()).hexdigest()
            def stage(name, client):
                out = self.root/name
                cohort.stage_service(self.dest, self.commit, pin, archives, pins, 'arm64', out, client)
                return out
            with self.assertRaises(ValueError):
                stage('wrong', pins[0])
            self.assertFalse((self.root/'wrong').exists())
            bare = stage('bare', None)
            self.assertFalse(list(bare.glob('*.tar')))
            self.assertNotIn('clientSupplement', json.loads((bare/'handoff.json').read_bytes()))
            selected = stage('client', pins[1])
            self.assertEqual([p.name for p in selected.glob('*.tar')], ['frpc-arm64.tar'])
            self.assertEqual((selected/'frpc-arm64.tar').read_bytes(), (self.dest/'frpc-arm64.tar').read_bytes())
            self.assertEqual(json.loads((selected/'handoff.json').read_bytes())['clientSupplement']['frpcSHA256'], pins[1])

            def receive(out, args):
                from io import StringIO
                with patch('sys.stderr', StringIO()), patch('sys.stdout', StringIO()):
                    cohort.verify_handoff_cli(['--directory', str(out), '--source-commit', self.commit,
                        '--arch', 'arm64', '--cohort', str(self.dest/'cohort.json'), '--cohort-sha256', pin] + args)
            client = ['--frpc-archive', str(archives[1]), '--frpc-archive-sha256', pins[1],
                      '--frpc-sha256', pins[1]]
            archives[0].unlink()  # Only the selected release input travels.
            receive(selected, client)
            receive(bare, [])
            for out, args in ((bare, client), (selected, []), (selected, client[:-2]),
                              (selected, client[:-1]+[pins[0]]), (selected, client[:3]+[pins[0]]+client[4:])):
                with self.assertRaises(SystemExit):
                    receive(out, args)
            (selected/'frpc-arm64.tar').write_bytes(b'changed')
            with self.assertRaises(SystemExit):
                receive(selected, client)

    @unittest.skipUnless(sys.platform == 'linux', 'requires Linux renameat2')
    def test_receive_detached_service_handoff(self):
        self.stage_script()
        self.invoke(checker=True)
        approved = self.root/'cohort.json'
        shutil.copyfile(self.dest/'cohort.json', approved)
        pin = sha256(approved.read_bytes()).hexdigest()
        for arch in cohort.ARCHES:
            out = self.root/arch
            cohort.stage_service(self.dest, self.commit, pin, None, None, arch, out, None)
        shutil.rmtree(self.dest)
        for arch in cohort.ARCHES:
            out = self.root/arch
            kit = out/'happy-managed-stcp'
            argv = [sys.executable, '-IBS', str(SCRIPT), 'verify-handoff', '--directory', str(out),
                    '--source-commit', self.commit, '--cohort', str(approved), '--cohort-sha256', pin, '--arch', arch]
            def check(ok, args=argv):
                ran = subprocess.run(args, capture_output=True, text=True)
                self.assertEqual(ran.returncode, 0 if ok else 2, ran.stderr)
                self.assertEqual(bool(ran.stdout), ok)
            check(True)
            check(False, argv + ['--arch', arch])
            for old, new in ((pin, 'a'*64), (self.commit, 'c'*40),
                             (arch, 'arm64' if arch == 'amd64' else 'amd64')):
                check(False, [new if item == old else item for item in argv])
            for folder in (out, kit, kit/arch):
                (folder/'extra').touch()
                check(False)
                (folder/'extra').unlink()
            for f in (out/'handoff.json', kit/'build-managed-stcp.py', *(kit/arch).iterdir()):
                raw = f.read_bytes()
                f.write_bytes(raw+b' ')
                check(False)
                f.write_bytes(raw)
                held = self.root/'held'
                f.rename(held)
                f.symlink_to(held)
                check(False)
                f.unlink()
                held.rename(f)
            note = out/'handoff.json'
            original = note.read_bytes()
            # A changed note after the first read must invalidate the entire result.
            checked = cohort.pair['checked_bundle']
            def late(*args):
                result = checked(*args)
                note.write_bytes(original + b' ')
                return result
            with patch.dict(cohort.pair, {'checked_bundle': late}), self.assertRaises(ValueError):
                cohort.verify_handoff(cohort.argparse.Namespace(directory=out, arch=arch, cohort=approved,
                    source_commit=self.commit, cohort_sha256=pin, frpc_sha256=None))
            note.write_bytes(original)
            alias = self.root/'alias'
            os.link(note, alias)
            check(False)
            alias.unlink()
            note.chmod(0o644)
            check(False)
            note.chmod(0o600)
            check(True)

    @unittest.skipUnless(sys.platform == 'linux', 'requires Linux renameat2')
    def test_stage_service_refuses_changed_bytes_and_late_dest(self):
        self.stage_script()
        self.invoke(checker=True)
        pin = sha256((self.dest/'cohort.json').read_bytes()).hexdigest()
        out = self.root/'install'
        def stage():
            cohort.stage_service(self.dest, self.commit, pin, None, None, 'amd64', out, None)
        original = cohort.copy_role
        for name in ('happy', 'happy-frp-managed-helper', 'managed-stcp.json', 'build-managed-stcp.py'):
            def change(*args):
                original(*args)
                if args[1] == name:
                    with os.fdopen(os.open(name, os.O_WRONLY | os.O_TRUNC, dir_fd=args[2]), 'wb') as dest:
                        dest.write((self.dest/'arm64'/name).read_bytes() if name == 'happy' else b'changed')
            with patch.object(cohort, 'copy_role', change), self.assertRaises(ValueError):
                stage()
            self.assertFalse(out.exists())
        previous = []
        def race(*args):
            original(*args)
            if not previous:
                out.mkdir()
                previous.append(out.stat())
        with patch.object(cohort, 'copy_role', race), self.assertRaises(FileExistsError):
            stage()
        self.assertTrue(os.path.samestat(previous[0], out.stat()))
        self.assertEqual(list(out.iterdir()), [])

    @unittest.skipUnless(sys.platform == 'linux', 'requires Linux renameat2')
    def test_stage_service_rejects_parent_or_handoff_replacement(self):
        self.stage_script()
        self.invoke(checker=True)
        pin = sha256((self.dest/'cohort.json').read_bytes()).hexdigest()
        original = cohort.copy_role
        for swap in ('parent', 'stage'):
            parent = self.root/swap
            parent.mkdir(mode=0o700)
            out = parent/'release'
            replacements = []
            def replace(*args):
                original(*args)
                if replacements:
                    return
                old = parent if swap == 'parent' else next(parent.iterdir())
                old.rename(self.root/('old-' + swap))
                old.mkdir(mode=0o700)
                (old/'untouched').write_bytes(b'other tree')
                replacements.append(old)
            with patch.object(cohort, 'copy_role', replace), self.assertRaises(ValueError):
                cohort.stage_service(self.dest, self.commit, pin, None, None, 'amd64', out, None)
            self.assertFalse(out.exists())
            other = replacements[0]
            self.assertEqual(list(other.iterdir()), [other/'untouched'])
            self.assertEqual((other/'untouched').read_bytes(), b'other tree')

    def test_stage_service_bounds_each_role_before_open(self):
        from types import SimpleNamespace
        limits = {'happy': 128 << 20, 'happy-frp-managed-helper': 96 << 20,
                  'FRP-LICENSE': 1 << 20, 'managed-stcp.json': 4096, 'build-managed-stcp.py': 256 << 10,
                  'frpc-amd64.tar': 34 << 20, 'frpc-arm64.tar': 34 << 20}
        with patch.object(cohort.os, 'open', side_effect=AssertionError('oversize role opened')):
            for name, limit in limits.items():
                for wrong in (0, limit + 1):
                    with self.subTest(role=name, size=wrong), self.assertRaises(ValueError):
                        cohort.copy_role(41, name, 42, 0o644, SimpleNamespace(st_size=wrong))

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
        self.assertFalse((self.dest/'build-managed-stcp.py').exists())
        self.assertNotIn('systemdChecker', report)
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
            fixture_program(program, 'arm64')
        with patch.dict(cohort.build_pair.__globals__, {'stage':stage}), \
             patch.object(cohort.subprocess, 'check_output', return_value=b'go1.27.5'), \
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

    def test_producer_rejects_incompatible_metadata_and_roles(self):
        for arch in ('amd64', 'arm64'):
            directory = self.root / arch
            self.build(None, arch, directory, stamp_owner=True)
            path = directory / 'managed-stcp.json'
            original = json.loads(path.read_bytes())
            self.assertEqual(cohort.bundle_pin(directory, arch), sha256(path.read_bytes()).hexdigest())
            for key, bad in (('sourceSHA256', '1' * 64), ('patchSHA256', '2' * 64),
                             ('frp', 'v0.0.0'), ('extra', True), ('frp', None)):
                with self.subTest(arch=arch, key=key, value=bad):
                    changed = dict(original)
                    if bad is None:
                        del changed[key]
                    else:
                        changed[key] = bad
                    path.write_text(json.dumps(changed))
                    with self.assertRaises(ValueError):
                        cohort.bundle_pin(directory, arch)
            with self.subTest(arch=arch, key='duplicate'):
                path.write_text('{"linux":"ignored",' + json.dumps(original)[1:])
                with self.assertRaises(ValueError):
                    cohort.bundle_pin(directory, arch)
            with self.subTest(arch=arch, key='helper'):
                helper = directory / 'happy-frp-managed-helper'
                helper.write_bytes((directory / 'happy').read_bytes())
                original['files'][helper.name] = original['files']['happy']
                path.write_text(json.dumps(original))
                with self.assertRaises(ValueError):
                    cohort.bundle_pin(directory, arch)

    def test_fresh_pair_does_not_inherit_group_write_from_shared_umask(self):
        vendor = self.root / 'vendor'
        vendor.mkdir()
        license_file = vendor / 'LICENSE'
        license_file.write_bytes(b'upstream fixture')
        license_file.chmod(0o664)

        def stub_build(args, **kwargs):
            if args[:2] == ['go', 'list']:
                return
            self.assertEqual(args[:2], ['go', 'build'])
            fixture_program(Path(args[args.index('-o') + 1]), kwargs['env']['GOARCH'])

        previous = os.umask(0o002)
        try:
            with patch.dict(cohort.build_pair.__globals__, {'stage': lambda archive, work: (work, vendor)}), \
                 patch.object(cohort.subprocess, 'check_output', return_value=b'go1.27.5'), \
                 patch.object(cohort.subprocess, 'run', stub_build):
                for arch in ('amd64', 'arm64'):
                    with self.subTest(arch=arch):
                        target = self.root / arch
                        cohort.build_pair(self.root / 'fixture.zip', arch, target, stamp_owner=True)
                        self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o755)
                        for name, mode in (('happy', 0o755), ('happy-frp-managed-helper', 0o755),
                                           ('FRP-LICENSE', 0o644), ('managed-stcp.json', 0o644)):
                            self.assertEqual(stat.S_IMODE((target / name).stat().st_mode), mode)
                        self.assertEqual(cohort.bundle_pin(target, arch),
                                         sha256((target / 'managed-stcp.json').read_bytes()).hexdigest())
                        self.assertEqual(stat.S_IMODE(license_file.stat().st_mode), 0o664)
                        # Existing files remain untouched and the gate still refuses them.
                        (target / 'FRP-LICENSE').chmod(0o664)
                        with self.assertRaises(ValueError):
                            cohort.bundle_pin(target, arch)
                        with self.assertRaises(ValueError):
                            cohort.build_pair(self.root / 'fixture.zip', arch, target)
                        self.assertEqual(stat.S_IMODE((target / 'FRP-LICENSE').stat().st_mode), 0o664)
        finally:
            os.umask(previous)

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


for case in ('dirty','revision','tag','isa','web','pair','wrong-source','during-inspect',
             'frp-version', 'unpatched', 'different-tree', 'dep-drift', 'extra-replace',
             'duplicate-frp', 'missing-deps', 'owner-sum', 'owner-old', 'owner-stock', 'owner-local',
             'owner-other', 'owner-duplicate', 'owner-no-deps'):
    def check(self, case=case):
        self.bad = case
        with self.assertRaises(ValueError):
            self.invoke()
        self.assertFalse(self.dest.exists())
    setattr(Cohort,'test_reject_'+case,check)

if __name__ == '__main__':
    unittest.main()
