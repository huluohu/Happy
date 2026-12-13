"""Run the actual Debian shell receiver with its fixed volume relocated to a private fixture."""
import hashlib
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest


RECEIVER = (Path(__file__).resolve().parents[1] / 'docker/receive-private-file.sh').read_text()
LIMITS = {'management-tls.json': 96 << 10, 'management-ca.pem': 1 << 20}


@unittest.skipUnless(sys.platform == 'linux', 'requires Linux Docker image shell utilities')
class PrivateImport(unittest.TestCase):
    def setUp(self):
        fixture = tempfile.TemporaryDirectory()
        self.addCleanup(fixture.cleanup)
        self.root = Path(fixture.name)
        self.volume = self.root / 'volume'
        self.volume.mkdir(mode=0o700)
        self.script = RECEIVER.replace('/var/lib/happy/', './volume/')
        self.assertNotIn('/var/lib/happy', self.script)

    def receive(self, name, data, *, fail=False, before='', extra=None):
        if extra is None:
            extra = [hashlib.sha256(data).hexdigest()] if name in LIMITS else []
        result = subprocess.run(['/bin/sh', '-c', before + self.script, '--', name, *extra], cwd=self.root,
                                input=data, capture_output=True, timeout=5)
        self.assertEqual(result.returncode != 0, fail, name)
        self.assertEqual(result.stdout, b'')
        self.assertNotIn(b'synthetic-private', result.stderr)
        for arg in extra:
            if arg:
                self.assertNotIn(arg.encode(), result.stderr)
        self.assertEqual(list(self.volume.glob('.private-input.*')), [])
        return result.stderr

    def test_clean_short_eof_and_substitution_never_publish(self):
        source = self.root / 'private'
        source.write_bytes(b'synthetic-private\ncomplete fixture\n')
        expected = subprocess.check_output(['sha256sum', str(source)]).split()[0].decode()
        for name in LIMITS:
            whole = source.read_bytes()
            for payload in (whole[:-1], whole[:12], whole[:-1] + b'!', whole + b'!'):
                result = self.receive(name, payload, extra=[expected], fail=True)
                self.assertEqual(result, b'management_input_mismatch\n')
                self.assertFalse((self.volume / name).exists())
            for extra in ([], [''], [expected[:-1]], ['z' * 64], [expected, expected]):
                self.receive(name, whole, extra=extra, fail=True)
                self.assertFalse((self.volume / name).exists())
            self.receive(name, whole, extra=[expected])
            self.assertEqual((self.volume / name).read_bytes(), whole)

    def test_bounded_tls_files_are_create_only(self):
        for name, limit in LIMITS.items():
            target = self.volume / name
            data = b'synthetic-private'.ljust(limit, b'x')
            for bad in (b'', data + b'x'):
                self.receive(name, bad, fail=True)
                self.assertFalse(target.exists())
            self.receive(name, data)
            info = target.lstat()
            self.assertEqual(stat.S_IMODE(info.st_mode), 0o600)
            self.assertEqual(info.st_nlink, 1)
            self.receive(name, b'synthetic-private replacement', fail=True)
            self.assertEqual(target.stat().st_ino, info.st_ino)
            self.assertEqual(target.read_bytes(), data)

    def test_does_not_follow_or_replace_existing_entries(self):
        other = self.root / 'outside'
        other.write_bytes(b'keep')
        for name in LIMITS:
            target = self.volume / name
            for link in (other, self.root / 'absent', self.root):
                target.symlink_to(link)
                self.receive(name, b'synthetic-private', fail=True)
                self.assertEqual(target.readlink(), link)
                self.assertEqual(other.read_bytes(), b'keep')
                self.assertFalse((self.root / 'absent').exists())
                target.unlink()
            target.mkdir()
            self.receive(name, b'synthetic-private', fail=True)
            self.assertEqual(list(target.iterdir()), [])

    def test_failed_transfer_and_unapproved_names(self):
        for name in LIMITS:
            self.receive(name, b'synthetic-private', fail=True,
                         before='head() { printf synthetic-private; return 1; };\n')
        for name in ('../management-tls.json', 'management-tls.json.bak', 'state.json', 'other.pem', ''):
            self.receive(name, b'synthetic-private', fail=True)
        self.assertEqual(list(self.volume.iterdir()), [])
        self.assertFalse((self.root / 'management-tls.json').exists())

    def test_owner_digest_stream_is_bounded_create_only(self):
        name = 'owner-input.json'
        path = self.volume / name
        data = b'synthetic-private'.ljust(4096, b' ')
        pin = hashlib.sha256(data).hexdigest().encode()
        flag = ['--sha256-stdin']
        for frame in (b'', pin[:63], pin, b'z' * 64 + data, pin.upper() + data,
                      pin + b'\n' + data, pin + data[:-1], pin + data[:-1] + b'x',
                      hashlib.sha256(data + b'x').hexdigest().encode() + data + b'x'):
            error = self.receive(name, frame, extra=flag, fail=True)
            self.assertNotIn(pin, error)
            self.assertFalse(path.exists())
        for other in ('password-policy.json', 'management-tls.json', 'management-ca.pem'):
            self.receive(other, pin + data, extra=flag, fail=True)
        self.receive(name, pin + data, extra=flag * 2, fail=True)
        self.receive(name, pin + data, extra=flag)
        info = path.lstat()
        self.assertEqual((stat.S_IMODE(info.st_mode), info.st_nlink), (0o600, 1))
        other = b'synthetic-private replacement'
        self.receive(name, hashlib.sha256(other).hexdigest().encode() + other, extra=flag, fail=True)
        self.assertEqual(path.lstat().st_ino, info.st_ino)
        self.assertTrue(path.read_bytes() == data)

    def test_owner_digest_pipe_does_not_publish_a_short_body(self):
        data = b'synthetic-private input'
        pin = hashlib.sha256(data).hexdigest().encode()
        name = 'owner-input.json'
        target = self.volume / name
        for body in (data[:-1], data):
            result = subprocess.run(
                ['/bin/sh', '-c', self.script, '--', name, '--sha256-stdin'],
                cwd=self.root, input=pin + body, capture_output=True, timeout=5)
            self.assertEqual(result.returncode == 0, body == data)
            self.assertNotIn(pin, result.stderr + result.stdout)
            self.assertNotIn(b'synthetic-private', result.stderr + result.stdout)
            self.assertEqual(target.exists(), body == data)
        self.assertTrue(target.read_bytes() == data)

    def test_owner_and_policy_still_allow_atomic_replacement(self):
        for name in ('owner-input.json', 'password-policy.json'):
            target = self.volume / name
            target.write_bytes(b'original')
            self.receive(name, b'synthetic-private', extra=['a' * 64], fail=True)
            self.receive(name, b'synthetic-private', fail=True,
                         before='cat() { printf synthetic-private; return 1; };\n')
            self.assertEqual(target.read_bytes(), b'original')
            self.receive(name, b'synthetic-private')
            self.assertEqual(target.read_bytes(), b'synthetic-private')
            self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o600)


if __name__ == '__main__':
    unittest.main()
