"""Offline review only: synthetic file headers, no executable is run."""
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path(__file__).with_name('build-managed-stcp.py').resolve()
spec = importlib.util.spec_from_file_location('managed', SCRIPT)
managed = importlib.util.module_from_spec(spec)
spec.loader.exec_module(managed)


def sha(data):
    return hashlib.sha256(data).hexdigest()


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
        body = {'Version': 1, 'Helper':list(bytes.fromhex(self.files[self.helper.name])),
                'Token': 'PRIVATE_FIXTURE', 'Key': 'PRIVATE_FIXTURE',
                'Owner': [1]*32, 'Boot': [2]*32, 'Installation': [3]*32, 'Manifest': [4]*32,
                'Port': 18443, 'Cert': 'fixture', 'CA': 'fixture', 'Routes': [], 'Retire': {}}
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
