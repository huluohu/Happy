"""Owned, non-root first-install layout; no DSM, real accounts or policy dataset."""
import fcntl
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parents[1]
COMMAND = HERE/"import-password-policy.py"
POLICY = b'{"version":1,"source":"fixture","license":"owned","entries":["synthetic"]}'


def digest(data):
    return hashlib.sha256(data).hexdigest()


class FirstPolicy(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.target, self.var = root/"payload", root/"var"
        self.app = self.var/"happy"
        self.app.mkdir(mode=0o700, parents=True)
        self.destination = self.app/"password-policy.json"
        self.exe = self.target/"bin"/"happy"
        self.exe.parent.mkdir(parents=True)
        self.source = root/"policy"
        self.source.write_bytes(POLICY)
        self.source.chmod(0o600)
        self.check(b'printf \'{"status":"valid","entryCount":1}\\n\'')
        self.env = dict(SYNOPKG_PKGNAME="Happy", SYNOPKG_PKGVAR=str(self.var), SYNOPKG_PKGDEST=str(self.target))
        self.command = root/COMMAND.name
        code = COMMAND.read_text().replace('pwd.getpwnam("Happy")', 'pwd.getpwuid(os.getuid())')
        code = code.replace('r"/volume[1-9][0-9]*/@appstore/Happy"', repr(str(self.target)))
        code = code.replace('r"/volume[1-9][0-9]*/@appdata/Happy"', repr(str(self.var)))
        self.command.write_text(code)
        (root/"lifecycle.py").write_bytes((HERE/"lifecycle.py").read_bytes())

    def check(self, body):
        self.exe.write_bytes(b"""#!/bin/sh
[ "$#" = 3 ] && [ "$1" = password-policy-check ] && [ "$2" = --file ] || exit 45
[ "$(cat "$3")" = '""" + POLICY + b"""' ] || exit 46
""" + body + b"\n")
        self.exe.chmod(0o755)
        self.args = ["--binary-sha256", digest(self.exe.read_bytes()), "--policy", str(self.source),
                     "--policy-sha256", digest(POLICY), "--confirm", "import-first-policy"]

    def call(self, *args, tool=None, **env):
        proc = subprocess.run([sys.executable, "-IBS", str(tool or self.command), *(args or self.args)],
                              env=dict(self.env, **env), capture_output=True, timeout=6)
        self.assertNotIn(b"synthetic", proc.stdout+proc.stderr)
        return proc

    def test_only_first_install_copies_approved_policy_without_authorizing_start(self):
        self.assertNotEqual(self.call(tool=COMMAND).returncode, 0)
        self.assertFalse(self.call().returncode)
        self.assertEqual(list(self.app.iterdir()), [self.destination])
        self.assertEqual(self.destination.read_bytes(), POLICY)
        self.assertEqual(self.source.read_bytes(), POLICY)
        before = self.destination.stat()
        self.assertEqual(before.st_mode & 0o777, 0o600)
        self.assertEqual(before.st_nlink, 1)
        self.assertNotEqual(self.call().returncode, 0)
        self.assertTrue(os.path.samestat(before, self.destination.stat()))

    def test_refuses_wrong_pin_phase_busy_or_nonempty_install(self):
        for i in (1, 5):
            args = self.args.copy()
            args[i] = "f"*64
            self.assertNotEqual(self.call(*args).returncode, 0)
        self.assertNotEqual(self.call(*self.args[:-2]).returncode, 0)
        self.assertNotEqual(self.call(*self.args, *self.args).returncode, 0)
        self.assertNotEqual(self.call(SYNOPKG_PKG_STATUS="INSTALL").returncode, 0)
        for directory in (self.app, self.var):
            fd = os.open(directory, os.O_DIRECTORY)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX)
                self.assertNotEqual(self.call().returncode, 0)
            finally:
                os.close(fd)
        for name in ("enable", "state.json", "active", "other"):
            other = self.app/name
            other.write_text("preserve")
            self.assertNotEqual(self.call().returncode, 0)
            self.assertEqual(other.read_text(), "preserve")
            other.unlink()
        self.assertEqual(list(self.app.iterdir()), [])

    def test_refuses_unapproved_output_and_changed_staging(self):
        for body in (b"exit 5", b"cat \"$3\"", b"echo '{}'",
                     b'echo \'{"status":"valid","entryCount":0}\'',
                     b'echo \'{"status":"valid","entryCount":1}\'; echo unexpected >&2',
                     b'echo \'{"status":"valid","entryCount":1}\'; echo changed > "$3"'):
            self.check(body)
            self.assertNotEqual(self.call().returncode, 0)
            self.assertEqual(list(self.app.iterdir()), [])
            self.assertEqual(self.source.read_bytes(), POLICY)

    def test_rejects_unsafe_source_and_preserves_late_target(self):
        self.source.chmod(0o644)
        self.assertNotEqual(self.call().returncode, 0)
        self.source.chmod(0o600)
        link = self.source.with_suffix(".link")
        link.symlink_to(self.source)
        self.args[3] = str(link)
        self.assertNotEqual(self.call().returncode, 0)
        self.check(b'echo unrelated > "${3%/*}/password-policy.json"; echo \'{"status":"valid","entryCount":1}\'')
        self.assertNotEqual(self.call().returncode, 0)
        self.assertEqual(self.destination.read_text(), "unrelated\n")
        self.assertEqual(list(self.app.iterdir()), [self.destination])

    def test_missing_app_root_and_replaced_staging_are_not_adopted(self):
        self.app.rmdir()
        self.assertNotEqual(self.call().returncode, 0)
        self.assertFalse(self.app.exists())
        self.app.mkdir(mode=0o700)
        self.check(b'rm "$3" && echo unrelated > "$3"; echo \'{"status":"valid","entryCount":1}\'')
        self.assertNotEqual(self.call().returncode, 0)
        self.assertFalse(self.destination.exists())
        preserved, = self.app.iterdir()
        self.assertEqual(preserved.read_text(), "unrelated\n")
