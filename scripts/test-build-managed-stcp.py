"""Offline review only: synthetic file headers, no executable is run."""
import os
import hashlib
from contextlib import contextmanager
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
        inherited = dict(GIT_NO_REPLACE_OBJECTS='0', GOPRIVATE='github.com', GONOPROXY='*', GONOSUMDB='*',
                         GOINSECURE='*', GOVCS='*:all', GOPROXY='direct',
                         GOSUMDB='sum.golang.org https://example.invalid', GOAUTH='netrc',
                         GOAMD64='v3', GOARM64='v9.0', GOMODCACHE='/approved/go-modules')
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
            calls.append((argv[1], env['GOAMD64'], env['GOARM64']))
            if argv[1] == 'env':
                return b'go1.27.4'
            self.assertIn('-mod=readonly', argv)
            stamped = stamp and argv[-1] == './cmd/happy'
            self.assertIn('-buildvcs=true' if stamped else '-buildvcs=false', argv)
            if stamped:
                self.assertEqual(env.get('GIT_NO_REPLACE_OBJECTS'), '1')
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
                for check, stamp in ((True, False), (False, False), (False, True)):
                    with self.subTest(arch=arch, check_inputs=check, stamp_owner=stamp):
                        calls = []
                        if check:
                            with patch('builtins.print'):
                                managed.build_pair(Path('source.zip'), arch, None, check_inputs=True)
                        else:
                            with self.assertRaises(EndOfBuild):
                                managed.build_pair(Path('source.zip'), arch, None, stamp_owner=stamp)
                        steps = ['env', 'list'] + ([] if check else ['build', 'build'])
                        self.assertEqual(calls, [(step, 'v1', 'v8.0') for step in steps])
            self.assertEqual({k: managed.os.environ[k] for k in inherited}, inherited)


class DedicatedService(unittest.TestCase):
    def test_fixed_service_and_start_check_are_distinct(self):
        from contextlib import redirect_stdout
        from io import StringIO
        for arch, machine in (('amd64', 'x86_64'), ('arm64', 'aarch64')):
            with self.subTest(arch=arch), patch.object(managed.os, 'uname') as host, \
                 patch.object(managed.os, 'geteuid', return_value=1201), \
                 patch.object(managed.os, 'getegid', return_value=1202), \
                 patch.object(managed, 'service_inputs') as inputs, \
                 patch.object(managed, 'root_file') as installed:
                host.return_value.sysname, host.return_value.machine = 'Linux', machine
                pins = ['--script-sha256', '1'*64, '--bundle-sha256', '2'*64,
                        '--approved-sha256', '3'*64]
                output = StringIO()
                with redirect_stdout(output):
                    managed.service(pins, check=False)
                inputs.assert_called_once_with(arch, '1'*64, '2'*64, '3'*64)
                installed.assert_not_called()
                unit = output.getvalue()
                self.assertIn('User=1201\nGroup=1202\n', unit)
                self.assertNotIn('[Install]', unit)
                self.assertIn('Restart=no\n', unit)
                commands = [line.split('=', 1)[1].split() for line in unit.splitlines()
                            if line.startswith('Exec')]
                base = '/var/lib/happy-managed-stcp'
                owner = '/opt/happy-managed-stcp/' + arch + '/happy'
                args = ['--listen=127.0.0.1:16666', '--data=' + base + '/data']
                self.assertEqual(commands, [
                    ['/usr/bin/python3', '-I', '-B', '-S',
                     '/opt/happy-managed-stcp/build-managed-stcp.py', 'service-check', *pins],
                    [owner, 'management-tls-check', *args],
                    [owner, *args, '--password-policy=' + base + '/data/password-policy.json',
                     '--management-origin=https://127.0.0.1:16666',
                     '--management-tls-input=' + base + '/data/management-tls.json',
                     '--management-trust-ca', '--frp-managed-stcp-dir=' + base + '/profile',
                     '--frp-managed-stcp-sha256=' + '3'*64]])
                installed.return_value = unit.encode()
                with redirect_stdout(StringIO()) as guard:
                    managed.service(commands[0][6:], check=True)
                self.assertEqual(guard.getvalue(), '')
                self.assertEqual(installed.call_args.args[0],
                                 Path('/etc/systemd/system/happy-managed-stcp.service'))
                installed.return_value = unit.replace('1201', '1203').encode()
                with self.assertRaises(SystemExit), patch('sys.stderr', StringIO()):
                    managed.service(pins, check=True)

    def test_local_client_pin_is_explicit_arch_bound_and_rechecked(self):
        from contextlib import redirect_stdout
        from io import StringIO
        release = runpy.run_path(str(SCRIPT.with_name('frp-native-supplement.py')))
        self.assertEqual(managed.VERSION, 'v' + release['VERSION'])
        for arch, machine in (('amd64', 'x86_64'), ('arm64', 'aarch64')):
            pin = release['PINS'][arch][2]
            base = ['--script-sha256', '1'*64, '--bundle-sha256', '2'*64,
                    '--approved-sha256', '3'*64]
            pins = base + ['--frpc-sha256', pin]
            client = Path('/') / release['HELPERS'] / 'frpc'
            installed = {client.with_suffix('.sha256'): (pin + '\n').encode()}
            with self.subTest(arch=arch), patch.object(managed.os, 'uname') as host, \
                 patch.object(managed.os, 'geteuid', return_value=1201), \
                 patch.object(managed.os, 'getegid', return_value=1202), \
                 patch.object(managed, 'service_inputs'), patch.object(managed, 'root_path') as checked, \
                 patch.object(managed, 'root_file', side_effect=lambda path, limit: installed[path]), \
                 patch.object(managed, 'reviewed_directory') as directory, \
                 patch.object(managed, 'check_file') as binary, patch('sys.stderr', StringIO()):
                host.return_value.sysname, host.return_value.machine = 'Linux', machine
                output = StringIO()
                with redirect_stdout(output):
                    managed.service(pins, check=False)
                checked.assert_called_once_with(client)
                directory.assert_called_once_with(client.parent)
                binary.assert_called_once_with(directory.return_value.__enter__.return_value, 'frpc', pin, arch)
                unit = output.getvalue()
                self.assertEqual(unit.count('--frpc-sha256'), 1)
                command = next(line.split() for line in unit.splitlines() if ' service-check ' in line)
                self.assertEqual(command[6:], pins)
                installed[managed.UNIT] = unit.encode()
                managed.service(command[6:], check=True)
                self.assertEqual(binary.call_count, 2)
                with self.assertRaises(SystemExit):
                    managed.service(base, check=True)
                for wrong in (pins + pins[-2:], base + ['--frpc-sha256', '4'*64],
                              base + ['--frpc-sha256', release['PINS'][arch][3]]):
                    with self.assertRaises(SystemExit):
                        managed.service(wrong, check=False)
                installed[client.with_suffix('.sha256')] = b'0'*64 + b'\n'
                with self.assertRaises(SystemExit):
                    managed.service(pins, check=True)

    def test_cold_resume_remains_bound_to_an_independent_ledger_pin(self):
        from contextlib import redirect_stdout
        from io import StringIO
        pins = ['--script-sha256', '1'*64, '--bundle-sha256', '2'*64, '--approved-sha256', '3'*64]
        resume = ['--resume-ledger-sha256', '4'*64]
        for client in ([], ['--frpc-sha256', '5'*64]):
            with self.subTest(local=bool(client)), patch.object(managed.os, 'uname') as host, \
                 patch.object(managed.os, 'geteuid', return_value=1201), \
                 patch.object(managed.os, 'getegid', return_value=1202), \
                 patch.object(managed, 'service_inputs') as inputs, patch.object(managed, 'service_client'), \
                 patch.object(managed, 'root_file') as installed, patch('sys.stderr', StringIO()):
                host.return_value.sysname, host.return_value.machine = 'Linux', 'x86_64'
                output = StringIO()
                with redirect_stdout(output):
                    managed.service(pins + client + resume, check=False)
                inputs.assert_called_once_with('amd64', '1'*64, '2'*64, '3'*64, '4'*64)
                inputs.reset_mock()
                unit = output.getvalue()
                installed.return_value = unit.encode()
                commands = [line.split() for line in unit.splitlines() if line.startswith('Exec')]
                self.assertEqual(commands[0][6:], pins + client + resume)
                self.assertNotIn('resume', ' '.join(commands[1]))
                self.assertEqual(commands[2][-1], '--frp-managed-stcp-resume-sha256=' + '4'*64)
                self.assertIn('--frp-managed-stcp-sha256=' + '3'*64, commands[2])
                managed.service(commands[0][6:], check=True)
                inputs.assert_called_once_with('amd64', '1'*64, '2'*64, '3'*64, '4'*64)
                for change in ([], ['--resume-ledger-sha256', '6'*64]):
                    with self.assertRaises(SystemExit):
                        managed.service(pins + client + change, check=True)
                for wrong in (resume * 2, ['--resume-ledger-sha256', '0'*64],
                              ['--resume-ledger-sha256', 'invalid']):
                    with self.assertRaises(SystemExit):
                        managed.service(pins + client + wrong, check=False)

    def test_prepare_unit_is_not_activation_and_cannot_be_repurposed(self):
        from contextlib import redirect_stdout
        from io import StringIO
        common = ['--script-sha256', '1'*64, '--bundle-sha256', '2'*64]
        leaf = ','.join(ch*64 for ch in '3456')
        option = ['--certificate-pins', leaf]
        for arch, machine in (('amd64', 'x86_64'), ('arm64', 'aarch64')):
            with self.subTest(arch=arch), patch.object(managed.os, 'uname') as host, \
                 patch.object(managed.os, 'geteuid', return_value=1201), \
                 patch.object(managed.os, 'getegid', return_value=1202), \
                 patch.object(managed, 'service_installation', return_value={managed.HELPER: '7'*64}) as kit, \
                 patch.object(managed, 'preparation_profile') as profile, \
                 patch.object(managed, 'activation', side_effect=AssertionError('no activation')), \
                 patch.object(managed, 'root_file') as installed, patch('sys.stderr', StringIO()):
                host.return_value.sysname, host.return_value.machine = 'Linux', machine
                with redirect_stdout(StringIO()) as out:
                    managed.service(common + option, check=False)
                unit = out.getvalue()
                kit.assert_called_once_with(arch, '1'*64, '2'*64)
                profile.assert_called_once_with()
                self.assertNotIn('--approved-sha256', unit)
                self.assertNotIn('--frp-managed-stcp-sha256', unit)
                self.assertNotIn('--frp-managed-stcp-resume-sha256', unit)
                self.assertNotIn('[Install]', unit)
                self.assertIn('Restart=no\n', unit)
                commands = [line.split() for line in unit.splitlines() if line.startswith('Exec')]
                self.assertEqual(commands[0][6:], common + option)
                self.assertEqual(commands[2][-1], '--frp-managed-stcp-prepare-pins=' + '7'*64 + ',' + leaf)
                installed.return_value = unit.encode()
                managed.service(commands[0][6:], check=True)
                self.assertEqual(profile.call_count, 2)
                with self.assertRaises(SystemExit):
                    managed.service(common + ['--certificate-pins', leaf.replace('6', '8')], check=True)
                for wrong in ([], option*2, option+['--approved-sha256', '9'*64],
                              option+['--resume-ledger-sha256', '9'*64],
                              option+['--frpc-sha256', managed.CLIENT_PINS[arch]],
                              ['--certificate-pins', leaf.replace('6', '7')],
                              ['--certificate-pins', leaf.replace('6', '5')],
                              ['--certificate-pins', '4'*64]):
                    with self.assertRaises(SystemExit):
                        managed.service(common + wrong, check=False)

    def test_owner_init_command_only_prints_the_existing_interactive_action(self):
        from contextlib import redirect_stdout
        from io import StringIO
        pins = ['--script-sha256', '1'*64, '--bundle-sha256', '2'*64]
        for arch, machine in (('amd64', 'x86_64'), ('arm64', 'aarch64')):
            with self.subTest(arch=arch), patch.object(managed.os, 'uname') as host, \
                 patch.object(managed.os, 'geteuid', return_value=1201), \
                 patch.object(managed.os, 'getegid', return_value=1202), \
                 patch.object(managed, 'service_installation') as install, \
                 patch.object(managed.subprocess, 'run', side_effect=AssertionError), \
                 patch('sys.stderr', StringIO()), redirect_stdout(StringIO()) as out:
                host.return_value.sysname, host.return_value.machine = 'Linux', machine
                with patch.object(sys, 'argv', ['checker', 'owner-init-command', *pins]):
                    managed.main()
                install.assert_called_once_with(arch, '1'*64, '2'*64, first_owner=True)
                data = '/var/lib/happy-managed-stcp/data'
                self.assertEqual(json.loads(out.getvalue()), {'argv': [
                    '/opt/happy-managed-stcp/' + arch + '/happy', '--identity-action=initialize-interactive',
                    '--data=' + data, '--password-policy=' + data + '/password-policy.json']})
                before = out.getvalue()
                for extra in (pins, ['--approved-sha256', '3'*64], ['--identity-input', 'forbidden'],
                              ['--resume-ledger-sha256', '9'*64], ['--frpc-sha256', '8'*64]):
                    with self.assertRaises(SystemExit):
                        managed.owner_init_command(pins + extra)
                install.side_effect = ValueError
                with self.assertRaises(SystemExit):
                    managed.owner_init_command(pins)
                self.assertEqual(before, out.getvalue())

    def test_install_authority_requires_root_and_fixed_unaliased_paths(self):
        import stat
        from types import SimpleNamespace
        path = Path('/opt/happy-managed-stcp/amd64/happy')
        def metadata(candidate):
            if candidate == changed:
                return SimpleNamespace(st_uid=uid, st_mode=mode, st_nlink=links)
            return SimpleNamespace(st_uid=0, st_mode=stat.S_IFDIR | 0o755, st_nlink=2)
        with patch.object(Path, 'lstat', metadata):
            changed, uid, mode, links = path, 0, stat.S_IFREG | 0o755, 1
            managed.root_path(path)
            for changed, uid, mode, links in [
                (path, 1201, stat.S_IFREG | 0o755, 1),
                (path, 0, stat.S_IFREG | 0o775, 1),
                (path, 0, stat.S_IFREG | 0o755, 2),
                (path, 0, stat.S_IFLNK | 0o755, 1),
                (path.parent, 1201, stat.S_IFDIR | 0o755, 2),
                (path.parent.parent, 0, stat.S_IFDIR | 0o775, 2),
            ]:
                with self.assertRaises(ValueError):
                    managed.root_path(path)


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

    def test_local_client_requires_real_install_bytes_and_right_machine(self):
        client = self.base / 'frpc'
        sidecar = self.base / 'frpc.sha256'
        raw = self.helper.read_bytes()
        pin = sha(raw)
        sidecar.write_text(pin + '\n')
        sidecar.chmod(0o644)
        with patch.object(managed, 'CLIENT', client), patch.object(managed, 'root_path', lambda p: p.lstat()), \
             patch.dict(managed.CLIENT_PINS, {'amd64': pin, 'arm64': pin}):
            with self.assertRaises(FileNotFoundError):
                managed.service_client('amd64', pin)
            client.write_bytes(raw)
            client.chmod(0o755)
            managed.service_client('amd64', pin)
            with self.assertRaises(ValueError):
                managed.service_client('arm64', pin)
            client.chmod(0o644)
            with self.assertRaises(ValueError):
                managed.service_client('amd64', pin)
            client.chmod(0o755)
            client.write_bytes(raw + b'changed')
            with self.assertRaises(ValueError):
                managed.service_client('amd64', pin)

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
        checker = self.base / 'build-managed-stcp.py'
        raw_script = SCRIPT.read_bytes()
        export = dict(file=checker.name, sha256=sha(raw_script))
        v3 = dict(v2, format='happy-managed-stcp-cohort-v3', systemdChecker=export)
        self.run_review(approval + options(v3))  # missing sibling
        checker.write_bytes(raw_script)
        checker.chmod(0o644)
        self.assertEqual(self.run_review(approval + options(v3), True), self.run_review(approval, True))
        self.run_review(approval + options(dict(v3, systemdChecker=dict(export, file='other.py'))))
        checker.write_bytes(raw_script + b'changed')
        self.run_review(approval + options(v3))
        self.run_review(approval + options(dict(v3, systemdChecker=dict(export, sha256=sha(checker.read_bytes())))))
        checker.unlink()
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

    def ledger_fixture(self, target=1):
        # Fixed binding for client_fixture's Owner, Manifest, Helper and
        # ordered Service IDs, in ordinaryRecord's exact Go field order.
        binding = {'amd64': '5e808182ae4be562a8d776b016c6515a5b4a7a3897db6569d4f4197dc4ebe6d7',
                   'arm64': '86ca1d595a96047d4d8852c1361be8304cc4c9817f895b46e79a660e9cf2112e'}[self.arch]
        retired = ['', '']
        if target is not None:
            retired[target] = '07'*32
        raw = json.dumps(dict(format=1, binding=binding, version=1 if target is None else 2,
                              retired=retired), separators=(',', ':')).encode()
        ledger = self.profile / 'frp-ordinary-stcp-retirement-v1.json'
        ledger.write_bytes(raw)
        ledger.chmod(0o600)
        lock = ledger.with_suffix('.lock')
        lock.write_bytes(b'')
        lock.chmod(0o600)
        return ledger, raw

    def test_initial_clients_require_a_fresh_or_exact_unretired_profile(self):
        for arch in ('amd64', 'arm64'):
            self.build(arch)
            for target in (0, 1):
                body = self.client_fixture()
                body['Retire']['Service'] = body['Routes'][target]['Service']
                args = self.plan_args(body)
                first = self.run_review(args, True)
                self.assertEqual([row['slot'] for row in first['clients']], ['a', 'b'])
                ledger, raw = self.ledger_fixture(None)
                self.assertEqual(self.run_review(args, True), first)
                lock = ledger.with_suffix('.lock')
                pending = ledger.with_suffix('.pending')
                pending.touch()
                self.run_review(args)
                pending.unlink()
                changed = json.loads(raw)
                changed['binding'] = 'c'*64
                for other in (raw + b' ', json.dumps(changed, separators=(',', ':')).encode()):
                    ledger.write_bytes(other)
                    self.run_review(args)
                ledger, retired = self.ledger_fixture(target)
                self.run_review(args)
                self.assertEqual(ledger.read_bytes(), retired)
                ledger.write_bytes(raw)
                lock.unlink()
                self.run_review(args)
                ledger.unlink()
                lock.touch(mode=0o600)
                self.run_review(args)
                lock.unlink()
                pending.touch()
                self.run_review(args)
                pending.unlink()

    def test_review_supplies_both_pins_only_for_exact_cold_resume(self):
        for arch in ('amd64', 'arm64'):
            self.build(arch)
            for target in (0, 1):
                body = self.client_fixture()
                body['Retire']['Service'] = body['Routes'][target]['Service']
                args = self.plan_args(body)[:-2]
                ledger, raw = self.ledger_fixture(target)
                original = self.approval.read_bytes()
                option = ['--resume-ledger-sha256', sha(raw)]
                active = '--frp-managed-stcp-sha256=' + args[-1]
                self.assertEqual(self.run_review(args + option, True), {'arguments': [
                    active, '--frp-managed-stcp-resume-sha256=' + sha(raw)]})
                self.assertEqual(self.run_review(args, True), {'argument': active})
                self.assertEqual(ledger.read_bytes(), raw)
                self.assertEqual(self.approval.read_bytes(), original)
                self.run_review(args + option * 2)
                self.run_review(args + ['--resume-ledger-sha256', '0'*64])
                self.run_review(args + ['--resume-ledger-sha256', 'b'*64])
                self.run_review(self.prepare + option)
                self.run_review(self.plan_args(body) + option)

    def test_cold_resume_rejects_a_different_authority_or_unsettled_files(self):
        body = self.client_fixture()
        args = self.plan_args(body)[:-2]
        ledger, raw = self.ledger_fixture()
        option = ['--resume-ledger-sha256', sha(raw)]
        for change in ({'Owner': [4]*32}, {'Helper': [9]*32},
                       {'Retire': {**body['Retire'], 'Version': 2}},
                       {'Retire': {**body['Retire'], 'Request': [8]*32}},
                       {'Retire': {**body['Retire'], 'Service': body['Routes'][0]['Service']}}):
            self.run_review(self.plan_args({**body, **change})[:-2] + option)
        self.plan_args(body)
        for changed in (raw + b'\n', self.ledger_fixture(None)[1], self.ledger_fixture(0)[1]):
            ledger.write_bytes(changed)
            self.run_review(args + option)
            self.run_review(args + ['--resume-ledger-sha256', sha(changed)])
        ledger.write_bytes(raw)
        for path in (ledger, ledger.with_suffix('.lock')):
            path.chmod(0o640)
            self.run_review(args + option)
            path.chmod(0o600)
        pending = ledger.with_suffix('.pending')
        pending.touch()
        self.run_review(args + option)
        pending.unlink()
        lock = ledger.with_suffix('.lock')
        lock.write_bytes(b'busy')
        self.run_review(args + option)
        lock.unlink()
        self.run_review(args + option)
        lock.touch(mode=0o600)
        ledger.unlink()
        self.run_review(args + option)

    def test_prepare_profile_only_before_first_save_and_without_opening_secrets(self):
        for name in ('ca.crt', 'server.crt', 'a.crt', 'b.crt', 'server.key', 'token'):
            value = self.profile / name
            value.write_bytes(b'PRIVATE_FIXTURE')
            value.chmod(0o600)
        original = managed.os.open
        with patch.object(managed, 'STATE', self.base), patch.object(managed.os, 'open', wraps=original) as opened:
            managed.preparation_profile()
            self.assertEqual([call.args[0] for call in opened.call_args_list], [self.profile])
            for name in ('approved.json', managed.LEDGER, managed.LEDGER_LOCK, managed.LEDGER_BASE + '.pending'):
                stale = self.profile / name
                stale.touch(mode=0o600)
                with self.assertRaises(ValueError):
                    managed.preparation_profile()
                stale.unlink()
            key = self.profile / 'server.key'
            key.chmod(0o644)
            with self.assertRaises(ValueError):
                managed.preparation_profile()
            key.unlink()
            with self.assertRaises(FileNotFoundError):
                managed.preparation_profile()

    def test_fresh_identity_and_installed_identity_are_mutually_exclusive(self):
        script = self.base / 'build-managed-stcp.py'
        script.write_bytes(SCRIPT.read_bytes())
        data, unit = self.base / 'data', self.base / 'installed.service'
        data.mkdir(mode=0o700)
        for name in ('password-policy.json', 'management-tls.json', 'management-ca.pem'):
            (data / name).write_bytes(b'not interpreted by renderer')
            (data / name).chmod(0o600)
        self.bundle.rename(self.base / self.arch)
        state, marker = data / 'state.json', data / 'state.json.identity-required'
        pending = data / 'state.json.identity-pending'
        with patch.object(managed, 'KIT', self.base), patch.object(managed, 'STATE', self.base), \
             patch.object(managed, 'UNIT', unit), patch.object(managed, '__file__', str(script)), \
             patch.object(managed, 'root_directory'), patch.object(managed, 'root_path', lambda p: p.lstat()):
            def check(fresh, allowed):
                args = (self.arch, sha(script.read_bytes()), self.pin)
                if allowed:
                    self.assertEqual(managed.service_installation(*args, first_owner=fresh), self.files)
                else:
                    with self.assertRaises((ValueError, OSError)):
                        managed.service_installation(*args, first_owner=fresh)
            check(True, True)
            check(False, False)
            for conflict in (self.approval, unit, pending, data / 'state.json.lock', marker):
                conflict.touch(mode=0o600)
                check(True, False)
                conflict.unlink()
            state.write_bytes(b'PRIVATE_FIXTURE')
            state.chmod(0o600)
            check(True, False)
            check(False, False)
            marker.write_bytes(b'happy-identity-required-v0\n')
            marker.chmod(0o600)
            check(False, False)
            marker.write_bytes(b'happy-identity-required-v1\n')
            check(True, False)
            check(False, True)
            pending.symlink_to('missing')
            check(False, False)
            pending.unlink()
            marker.chmod(0o644)
            check(False, False)
            marker.chmod(0o600)
            os.link(marker, self.base / 'other')
            check(False, False)
            marker.unlink()
            marker.symlink_to(self.base / 'other')
            check(False, False)
            self.assertEqual(state.read_bytes(), b'PRIVATE_FIXTURE')

    def test_service_rechecks_actual_pair_approval_and_private_data(self):
        # Only the root ownership provision is substituted on this unprivileged fixture.
        (self.base / 'build-managed-stcp.py').write_bytes(SCRIPT.read_bytes())
        data = self.base / 'data'
        data.mkdir(mode=0o700)
        for name in ('state.json', 'password-policy.json', 'management-tls.json', 'management-ca.pem'):
            (data / name).write_bytes(b'not interpreted by renderer')
            (data / name).chmod(0o600)
        marker = data / 'state.json.identity-required'
        marker.write_bytes(b'happy-identity-required-v1\n')
        marker.chmod(0o600)
        body = self.client_fixture()
        approval = self.plan_args(body)[3]
        self.bundle.rename(self.base / self.arch)
        helper = self.base / self.arch / self.helper.name
        script = self.base / 'build-managed-stcp.py'
        with patch.object(managed, 'KIT', self.base), patch.object(managed, 'STATE', self.base), \
             patch.object(managed, '__file__', str(script)), patch.object(managed, 'root_directory'), \
             patch.object(managed, 'root_path', lambda p: p.lstat()):
            args = [self.arch, sha(script.read_bytes()), self.pin, approval]
            self.assertIsNone(managed.service_inputs(*args))
            for index in (1, 2, 3):
                wrong = args.copy()
                wrong[index] = '9' * 64
                with self.assertRaises(ValueError):
                    managed.service_inputs(*wrong)
            (data / 'state.json').chmod(0o644)
            with self.assertRaises(ValueError):
                managed.service_inputs(*args)
            (data / 'state.json').chmod(0o600)
            collision = self.plan_args({**body, 'Port': 16666})[3]
            with self.assertRaises(ValueError):
                managed.service_inputs(*args[:3], collision)
            self.assertEqual(self.plan_args(body)[3], approval)
            self.assertIsNone(managed.service_inputs(*args))
            ledger, raw = self.ledger_fixture()
            self.assertIsNone(managed.service_inputs(*args, sha(raw)))
            _, old = self.ledger_fixture(None)
            for pin in (sha(old), sha(raw)):
                with self.assertRaises(ValueError):
                    managed.service_inputs(*args, pin)
            self.assertEqual(ledger.read_bytes(), old)
            self.assertIsNone(managed.service_inputs(*args))
            helper.write_bytes(helper.read_bytes() + b'drift')
            with self.assertRaises(ValueError):
                managed.service_inputs(*args)

    def test_manual_retained_client_requires_the_original_cold_start_and_no_unit(self):
        from contextlib import redirect_stdout
        from io import StringIO
        unit, state, kit = (self.base / name for name in ('installed.service', 'installed-data', 'installed-kit'))
        client = self.base / 'frpc'

        def call(argv, ok=False):
            output = StringIO()
            with patch.object(sys, 'argv', [str(SCRIPT), 'manual-client-plan', *argv]), \
                 redirect_stdout(output), patch('sys.stderr', StringIO()) as err:
                if ok:
                    managed.main()
                else:
                    with self.assertRaises(SystemExit):
                        managed.main()
                    self.assertEqual(output.getvalue(), '')
                self.assertNotIn('PRIVATE_FIXTURE', err.getvalue() + output.getvalue())
            return json.loads(output.getvalue()) if ok else None

        for arch, target in [('amd64', 0), ('arm64', 1)]:
            self.build(arch)
            body = self.client_fixture()
            body['Retire']['Service'] = body['Routes'][target]['Service']
            args = self.plan_args(body)
            ledger, raw = self.ledger_fixture(target)
            client.write_bytes(self.owner.read_bytes() + b'-client')
            client.chmod(0o755)
            client_pin = sha(client.read_bytes())
            client.with_suffix('.sha256').write_text(client_pin + '\n')
            resume = ['--resume-ledger-sha256', sha(raw)]
            self.assertEqual(self.run_review(args[:-2] + resume, True), {'arguments': [
                '--frp-managed-stcp-sha256=' + args[3], '--frp-managed-stcp-resume-sha256=' + sha(raw)]})
            self.run_review(args + resume)
            full = ['--arch', arch, '--bundle', str(self.bundle), '--bundle-sha256', self.pin,
                    *args, *resume, '--frpc-sha256', client_pin]
            with patch.object(managed, 'KIT', kit), patch.object(managed, 'STATE', state), \
                 patch.object(managed, 'UNIT', unit), patch.object(managed, 'root_path', lambda p: p.lstat()), \
                 patch.object(managed, 'CLIENT', client), patch.object(managed, 'CLIENT_PINS', {arch: client_pin}), \
                 patch.object(managed, 'service_account', return_value=(arch, 1234, 1234)):
                suffix = '' if target else '-secondary'
                self.assertEqual(call(full, True), dict(format='happy-managed-stcp-client-plan-v2',
                    namedTLSHost='', relayIP='127.0.0.1', relayPort=18443,
                    clients=[dict(slot='ba'[target], retirementTarget=False,
                        certificateSHA256=self.certs[3-target], serviceName=('media', 'files')[target],
                        roles=['connector'+suffix, 'visitor'+suffix])]))
                self.assertEqual(ledger.read_bytes(), raw)
                for i in range(0, len(full), 2):
                    call(full[:i] + full[i+2:])
                    call(full + full[i:i+2])
                    call(full[:i+1] + ['e'*64] + full[i+2:])
                for path in (unit, state, kit):
                    path.touch()
                    call(full)
                    path.unlink()
                old = self.approval.read_bytes()
                self.approval.write_text(json.dumps({**body, 'Helper': [4]*32}))
                call(full)
                call(full[:9] + [sha(self.approval.read_bytes())] + full[10:])
                self.approval.write_bytes(old)
                _, wrong = self.ledger_fixture(1-target)
                call(full[:13] + [sha(wrong)] + full[14:])
                _, unretired = self.ledger_fixture(None)
                call(full[:13] + [sha(unretired)] + full[14:])
                ledger.write_bytes(raw)
                ledger.with_suffix('.pending').touch()
                call(full)
                ledger.with_suffix('.pending').unlink()
                client.write_bytes(client.read_bytes() + b'!')
                call(full)

    @contextmanager
    def installed_client_fixture(self):
        from contextlib import redirect_stdout
        from io import StringIO
        script = self.base / 'build-managed-stcp.py'
        script.write_bytes(SCRIPT.read_bytes())
        data = self.base / 'data'
        data.mkdir(mode=0o700)
        for name in ('state.json', 'password-policy.json', 'management-tls.json', 'management-ca.pem',
                     'state.json.identity-required'):
            (data / name).write_bytes(managed.IDENTITY_MARKER if name == managed.IDENTITY_FILE else b'fixture')
            (data / name).chmod(0o600)
        self.bundle.rename(self.base / self.arch)
        client = self.base / 'frpc'
        client.write_bytes((self.base / self.arch / 'happy').read_bytes() + b'-client')
        client.chmod(0o755)
        client_pin = sha(client.read_bytes())
        client.with_suffix('.sha256').write_text(client_pin + '\n')
        unit = self.base / 'happy-managed-stcp.service'

        def call(command, args, ok=True):
            output = StringIO()
            with patch.object(sys, 'argv', [str(script), command, *args]), \
                 redirect_stdout(output), patch('sys.stderr', StringIO()) as err:
                if ok:
                    managed.main()
                else:
                    with self.assertRaises(SystemExit):
                        managed.main()
                    self.assertEqual(output.getvalue(), '')
                self.assertNotIn('PRIVATE_FIXTURE', err.getvalue() + output.getvalue())
            return output.getvalue()

        with patch.object(managed, 'KIT', self.base), patch.object(managed, 'STATE', self.base), \
             patch.object(managed, '__file__', str(script)), patch.object(managed, 'root_directory'), \
             patch.object(managed, 'root_path', lambda p: p.lstat()), patch.object(managed, 'UNIT', unit), \
             patch.object(managed, 'CLIENT', client), patch.object(managed, 'CLIENT_PINS', {self.arch: client_pin}), \
             patch.object(managed, 'service_account', return_value=(self.arch, 1234, 1234)):
            yield script, unit, client, client_pin, call

    def test_installed_initial_client_plan_requires_the_unretired_unit(self):
        import fcntl
        self.build('arm64')
        with self.installed_client_fixture() as (script, unit, client, client_pin, call):
            args = self.plan_args(self.client_fixture())
            pins = ['--script-sha256', sha(script.read_bytes()), '--bundle-sha256', self.pin,
                    *args[2:4], '--frpc-sha256', client_pin]
            export = 'service-initial-client-plan'
            full = pins + args[-2:]
            text = call('service', pins)
            unit.write_text(text)
            call(export, full, False)  # No positive evidence of owner initialization.
            ledger, raw = self.ledger_fixture(None)
            original = self.approval.read_bytes()
            expected = dict(format='happy-managed-stcp-client-plan-v1', relayIP='127.0.0.1',
                            relayPort=18443, namedTLSHost='', clients=[
                dict(slot='a', roles=['connector', 'visitor'], serviceName='files',
                     certificateSHA256=self.certs[2], retirementTarget=False),
                dict(slot='b', roles=['connector-secondary', 'visitor-secondary'], serviceName='media',
                     certificateSHA256=self.certs[3], retirementTarget=True)])
            lock = ledger.with_suffix('.lock')
            output = print

            def while_locked(*a, **kw):
                with lock.open('rb') as contender:
                    with self.assertRaises(BlockingIOError):
                        fcntl.flock(contender, fcntl.LOCK_EX | fcntl.LOCK_NB)
                self.assertTrue(kw.get('flush'))
                output(*a, **kw)

            with patch('builtins.print', while_locked):
                self.assertEqual(json.loads(call(export, full)), expected)
            call('service-client-plan', full, False)
            for wrong in (pins, full + args[-2:], full[:6] + full[8:],
                          full[:-1] + [','.join(reversed(self.certs[2:]))],
                          full[:7] + ['1'*64] + full[8:], full[:5] + ['1'*64] + full[6:]):
                call(export, wrong, False)
            with lock.open('rb') as live:
                fcntl.flock(live, fcntl.LOCK_EX | fcntl.LOCK_NB)
                call(export, full, False)
            self.assertEqual(ledger.read_bytes(), raw)
            self.assertEqual(self.approval.read_bytes(), original)
            self.assertEqual(unit.read_text(), text)
            pending = ledger.with_suffix('.pending')
            pending.touch()
            call(export, full, False)
            pending.unlink()
            ledger.write_bytes(raw + b' ')
            call(export, full, False)
            ledger.write_bytes(raw)
            unit.write_text(call('service', pins[:-2]))
            call(export, full, False)
            unit.write_text(text)
            pinned = client.read_bytes()
            client.write_bytes(pinned + b'!')
            call(export, full, False)
            client.write_bytes(pinned)
            # A byte-identical replacement after the final read still invalidates the plan.
            read = managed.root_file
            for entry in (unit, client, lock, ledger, self.approval):
                def change(path, limit):
                    result = read(path, limit)
                    if path == unit:
                        tmp = self.base / 'replacement'
                        tmp.write_bytes(entry.read_bytes())
                        tmp.chmod(entry.stat().st_mode & 0o777)
                        tmp.replace(entry)
                    return result
                with patch.object(managed, 'root_file', change):
                    call(export, full, False)
                self.assertEqual(json.loads(call(export, full)), expected)
            _, retired = self.ledger_fixture()
            call(export, full, False)
            resume = ['--resume-ledger-sha256', sha(retired)]
            unit.write_text(call('service', pins + resume))
            call(export, full + resume, False)
            ledger.write_bytes(raw)
            call(export, full, False)

    def test_installed_resume_client_plan_is_only_the_remaining_slot(self):
        with self.installed_client_fixture() as (script, unit, client, client_pin, call):
            for target in (0, 1):
                body = self.client_fixture()
                body['Retire']['Service'] = body['Routes'][target]['Service']
                args = self.plan_args(body)
                ledger, raw = self.ledger_fixture(target)
                pins = ['--script-sha256', sha(script.read_bytes()), '--bundle-sha256', self.pin,
                        *args[2:4], '--frpc-sha256', client_pin, '--resume-ledger-sha256', sha(raw)]
                unit.write_text(call('service', pins))
                export = 'service-client-plan'
                full = pins + args[-2:]
                plan = json.loads(call(export, full))
                suffix = '' if target else '-secondary'
                self.assertEqual(plan, dict(format='happy-managed-stcp-client-plan-v2',
                    namedTLSHost='', relayIP='127.0.0.1', relayPort=18443,
                    clients=[dict(slot='ba'[target], retirementTarget=False,
                        certificateSHA256=self.certs[3-target], serviceName=('media', 'files')[target],
                        roles=['connector'+suffix, 'visitor'+suffix])]))
                self.assertEqual(call('service-check', pins), '')
                self.assertEqual(ledger.read_bytes(), raw)
                for wrong in (pins, full + args[-2:], full[:6] + full[8:], full[:8] + full[10:],
                              full[:-1] + [','.join(reversed(self.certs[2:]))],
                              full[:9] + ['1'*64] + full[10:], full[:5] + ['1'*64] + full[6:]):
                    call(export, wrong, False)
                call('service-check', full, False)
                unit.write_text(call('service', pins[:-2]))
                call(export, full, False)
                unit.write_text(call('service', pins))
                ledger.write_bytes(raw + b' ')
                call(export, full, False)
                ledger.write_bytes(raw)
                client.write_bytes(client.read_bytes() + b'!')
                call(export, full, False)
                client.write_bytes(client.read_bytes()[:-1])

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
