"""Real CLI and archive round trips with non-executable synthetic ELF fixtures."""
from hashlib import sha256
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch
import contextlib
import io

HERE = Path(__file__).resolve().parent
CLI = HERE/'linux-stcp-companion.py'
fixture = runpy.run_path(str(HERE/'test-build-managed-stcp-cohort.py'))
cohort = fixture['cohort']
helper = cohort.pair['HELPER']


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def save(path, value):
    path.write_text(json.dumps(value, sort_keys=True)+'\n')
    return digest(path)


@unittest.skipUnless(sys.platform == 'linux', 'exclusive Linux publisher')
class Companion(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.pair = self.root/'pair'
        self.service = self.pair/'service'
        self.service.mkdir(parents=True)
        self.programs, products, archives, bundles = {}, {}, {}, {}
        checker = self.service/'build-managed-stcp.py'
        checker.write_bytes((HERE/checker.name).read_bytes())
        checker.chmod(0o644)
        for arch in cohort.ARCHES:
            kit = self.service/arch
            kit.mkdir()
            files = {}
            for name in cohort.pair['FILES']:
                if name == 'FRP-LICENSE':
                    (kit/name).write_bytes(b'Upstream license fixture')
                else:
                    fixture['fixture_program'](kit/name, arch)
                files[name] = digest(kit/name)
            bundles[arch] = save(kit/'managed-stcp.json', dict(linux=arch, frp=cohort.pair['VERSION'],
                sourceSHA256=cohort.pair['ZIP'], patchSHA256=cohort.pair['PATCH'], files=files))
            owner = self.root/arch/'happy'
            owner.parent.mkdir()
            fixture['fixture_program'](owner, arch)
            owner.write_bytes(owner.read_bytes()+b'portable')
            self.programs[arch] = owner
            products[arch] = dict(sha256=digest(owner), verificationSHA256='4'*64)
            for product in ('happy', 'happy-native'):
                name = product+'-v1.2.3-linux-'+arch+'.tar.gz'
                archives[name] = sha256(name.encode()).hexdigest()
        self.common = dict(sourceCommit='a'*40, sourceTree='b'*40,
                           frontend=dict(node='24.22.2', npm='11.19.1', lockSHA256='5'*64))
        self.cohort = dict(format='happy-managed-stcp-cohort-v3', **self.common, bundles=bundles,
                           systemdChecker=dict(file=checker.name, sha256=digest(checker)), webSHA256='6'*64)
        self.receipt = dict(format='happy-linux-stcp-pair-v1', approved=False, **self.common,
                            archives=archives, products=products, sourceDateEpoch=1, version='v1.2.3',
                            cohortSHA256=save(self.service/'cohort.json', self.cohort), webDistSHA256='6'*64)
        self.pin = save(self.pair/'pairing.json', self.receipt)

    def call(self, action, arch='amd64', *, fail=False, more=(), version='v1.2.3', src=None,
             program=None, pin=None, portable=None, original=None):
        out = self.root/('happy-frp-v1.2.3-linux-'+arch+'.tar')
        dest = self.root/('received-'+arch)
        args = [sys.executable, '-IBS', str(CLI), action, '--arch', arch, '--version', version,
                '--source-commit', src or 'a'*40, '--source-tree', 'b'*40, '--pair-sha256', original or self.pin]
        if action == 'export':
            args += ['--pair', str(self.pair), '--output', str(out)]
        else:
            args += ['--archive', str(out), '--archive-sha256', pin or digest(out),
                     '--program', str(program or self.programs[arch]), '--output', str(dest),
                     '--portable-sha256', portable or self.receipt['archives']['happy-v1.2.3-linux-'+arch+'.tar.gz']]
        cmd = subprocess.run(args+list(more), capture_output=True, text=True)
        self.assertEqual(cmd.returncode, 2 if fail else 0, cmd.stderr)
        if fail:
            self.assertFalse(cmd.stdout)
        return out if action == 'export' else dest

    def test_export_receive_and_review(self):
        for arch in cohort.ARCHES:
            tar = self.call('export', arch)
            with tarfile.open(tar) as f:
                self.assertEqual(f.getnames(), ['pairing.json', 'cohort.json', 'managed-stcp.json', helper, 'FRP-LICENSE'])
            directory = self.call('receive', arch)
            self.assertEqual(set(p.name for p in directory.iterdir()), {helper, 'FRP-LICENSE', 'companion.json'})
            for name in (helper, 'FRP-LICENSE'):
                self.assertEqual(digest(directory/name), digest(self.service/arch/name))
            self.assertEqual((directory/helper).stat().st_mode & 0o777, 0o500)
            self.assertFalse(json.loads((directory/'companion.json').read_bytes())['approved'])
            self.call('receive', arch, fail=True)
            self.call('export', arch, fail=True)

    def test_mixed_build_or_stale_review(self):
        for opts in (dict(version='v1.2.4'), dict(src='f'*40), dict(original='d'*64),
                     dict(more=['--arch','amd64'])):
            self.call('export', fail=True, **opts)
        self.receipt['webDistSHA256'] = '7'*64
        self.pin = save(self.pair/'pairing.json', self.receipt)
        self.call('export', fail=True)

    def test_other_target_and_license_must_be_intact(self):
        (self.service/'arm64/FRP-LICENSE').write_bytes(b'changed')
        self.call('export', fail=True)

    def test_wrong_program_archive_or_source(self):
        self.call('export')
        for opts in (dict(src='d'*40), dict(version='v1.2.4'), dict(program=self.programs['arm64']),
                     dict(program=self.service/'amd64/happy'), dict(original='3'*64),
                     dict(pin='4'*64), dict(portable='5'*64)):
            self.assertFalse(self.call('receive', fail=True, **opts).exists())

    def test_rehashed_archive_with_extra_or_changed_member(self):
        path = self.call('export')
        raw = path.read_bytes()
        for changed in [raw+b'junk', raw.replace(b'Upstream license', b'UNTRUSTD license'),
                        raw.replace(b'FRP-LICENSE', b'../FRP-LICE'), raw[:-512],
                        raw.replace(b'happy-frp-managed-helper', b'happy-frp-managed-forged')]:
            self.assertNotEqual(raw, changed)
            path.write_bytes(changed)
            self.assertFalse(self.call('receive', fail=True).exists())

    def test_replace_program_or_race_output_before_commit(self):
        archive = self.call('export')
        dest = self.root/'received'
        program = self.programs['amd64']
        argv = ['receive', '--source-commit','a'*40, '--source-tree','b'*40,
                '--version','v1.2.3','--arch','amd64','--program',str(program),
                '--archive',str(archive),'--archive-sha256',digest(archive),
                '--output',str(dest),'--pair-sha256',self.pin,
                '--portable-sha256',self.receipt['archives']['happy-v1.2.3-linux-amd64.tar.gz']]
        api = runpy.run_path(str(CLI))
        original = api['receive']
        def changed(*args):
            ready = original(*args)
            if competing:
                dest.mkdir()
                (dest/'keep').write_bytes(b'not ours')
            else:
                program.rename(self.root/'saved')
                program.write_bytes((self.root/'saved').read_bytes())
                program.chmod(0o755)
            return ready
        for competing in [False, True]:
            with patch.dict(api['main'].__globals__, receive=changed), contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as stopped:
                    api['main'](argv)
                self.assertEqual(stopped.exception.code, 2)
            if competing:
                self.assertEqual(set(dest.iterdir()), {dest/'keep'})
                self.assertEqual((dest/'keep').read_bytes(), b'not ours')
            else:
                self.assertFalse(dest.exists())

    def test_replacement_input_path(self):
        self.call('export')
        owner = self.programs['amd64']
        owner.rename(self.root/'preserved')
        owner.symlink_to(self.root/'preserved')
        self.assertFalse(self.call('receive', fail=True).exists())


if __name__ == '__main__':
    unittest.main()
