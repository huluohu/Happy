"""Real Linux files, leases, rename and DSM hook dispatch; no DSM account or service."""
from contextlib import ExitStack, redirect_stderr, redirect_stdout
import fcntl
import hashlib
import io
import os
from pathlib import Path
import pwd
import re
import runpy
import tempfile
import unittest
from unittest.mock import patch

here = Path(__file__).resolve().parents[1]
command = runpy.run_path(str(here/"configure-launch.py"))["main"]
hooks = command.__globals__["hooks"]


def identity(path):
    info = path.lstat()
    return f"{info.st_dev}:{info.st_ino}"


class PendingWithdrawal(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        root = Path(stack.enter_context(tempfile.TemporaryDirectory())).resolve()
        target, self.var = root/"@appstore/Happy", root/"@appdata/Happy"
        self.app = self.var/"happy"
        self.app.mkdir(parents=True, mode=0o700)
        self.binary = target/"bin/happy"
        self.binary.parent.mkdir(parents=True)
        self.binary.write_bytes(b"not executed")
        self.binary.chmod(0o755)
        self.pin = hashlib.sha256(self.binary.read_bytes()).hexdigest()
        self.state = self.app/"state.json.lock"
        self.state.touch(mode=0o600)
        (self.app/"state.json").write_bytes(b"retained")
        self.pending = self.app/".launch-abc_1234"
        self.pending.write_text(self.pin+"\n")
        self.pending.chmod(0o600)
        self.archive = self.var/(".withdrawn-launch-"+identity(self.pending).replace(":", "-"))
        self.args = ["--binary-sha256", self.pin, "--confirm", "withdraw-staged-manual-start",
                     "--grant-id", identity(self.pending), "--app-id", identity(self.app)]
        stack.enter_context(patch.dict(os.environ, dict(SYNOPKG_PKGNAME="Happy", SYNOPKG_PKGDEST=str(target),
                                                       SYNOPKG_PKGVAR=str(self.var)), clear=True))
        stack.enter_context(patch.object(pwd, "getpwnam", return_value=pwd.getpwuid(os.getuid())))
        match = re.fullmatch

        def layout(pattern, value, *args, **kwargs):
            if value in (str(target), str(self.var)):
                value = value.replace(str(root), "/volume1")
            return match(pattern, value, *args, **kwargs)

        stack.enter_context(patch.object(re, "fullmatch", side_effect=layout))
        stack.enter_context(patch("subprocess.run", side_effect=AssertionError))
        stack.enter_context(redirect_stdout(io.StringIO()))
        stack.enter_context(redirect_stderr(io.StringIO()))

    def hook(self, name):
        saved = os.umask(0o077)
        try:
            with patch.dict(os.environ, SYNOPKG_PKG_STATUS="UPGRADE", SYNOPKG_PKGVER="1.0-2",
                            SYNOPKG_OLD_PKGVER="1.0-1"):
                if name == "preupgrade":
                    return hooks["main"](name, "b"*64, "1.0-2", [])
                return hooks["main"](name, self.pin, "1.0-1", [])
        finally:
            os.umask(saved)

    def refuse(self, args=None, code=1):
        with self.assertRaises(SystemExit) as result:
            command(self.args if args is None else args)
        self.assertEqual(result.exception.code, code)

    def test_upgrade_without_ever_activating(self):
        for name in ("preupgrade", "preuninst"):
            with self.assertRaises(ValueError):
                self.hook(name)
        original = self.pending.lstat()
        command(self.args)
        self.assertFalse(self.pending.exists())
        self.assertTrue(os.path.samestat(self.archive.lstat(), original))
        self.assertEqual(self.archive.read_text(), self.pin+"\n")
        self.assertEqual(self.archive.stat().st_mode & 0o777, 0o600)
        for name in ("preupgrade", "preuninst"):
            self.assertEqual(self.hook(name), 0)
        self.assertEqual((self.app/"state.json").read_bytes(), b"retained")
        self.assertEqual(set(os.listdir(self.app)), {"state.json", "state.json.lock"})
        self.refuse()

    def test_enrollment_stage_does_not_prevent_withdrawal(self):
        marker = self.app/".folders-enrollment-incomplete"
        marker.touch()
        original = self.pending.lstat()
        command(self.args)
        self.assertTrue(os.path.samestat(self.archive.lstat(), original))
        self.assertFalse(self.pending.exists())
        self.assertTrue(marker.exists())

    def test_ambiguous_or_active(self):
        for name in ("active", "enable", "stopped-1", ".launch-other123"):
            with self.subTest(name=name):
                extra = self.app/name
                extra.touch()
                self.refuse()
                extra.unlink()
        self.assertTrue(self.pending.exists())

    def test_incomplete_or_foreign(self):
        for value in ("", self.pin, "b"*64+"\n"):
            self.pending.write_text(value)
            self.refuse()
            self.assertEqual(self.pending.read_text(), value)

    def test_no_replacement(self):
        self.archive.write_text("existing")
        self.refuse()
        self.assertEqual(self.archive.read_text(), "existing")
        self.assertTrue(self.pending.exists())

    def test_all_leases(self):
        for path in (self.var, self.app, self.state):
            fd = os.open(path, os.O_RDONLY)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                self.refuse()
            finally:
                os.close(fd)
        self.assertTrue(self.pending.exists())

    def test_same_bytes_new_object(self):
        self.pending.rename(self.app/"other")
        self.pending.write_text(self.pin+"\n")
        self.pending.chmod(0o600)
        self.refuse()
        self.assertTrue(self.pending.exists())

    def test_original_app_required(self):
        old = self.var/"old"
        self.app.rename(old)
        self.app.mkdir(mode=0o700)
        (old/self.state.name).rename(self.state)
        (old/self.pending.name).rename(self.pending)
        self.refuse()
        self.assertTrue(self.pending.exists())

    def test_directory_changed_during_check(self):
        sync = os.fsync

        def replaced(fd):
            sync(fd)
            self.app.rename(self.var/"original")
            self.app.mkdir(mode=0o700)

        with patch.object(os, "fsync", side_effect=replaced):
            self.refuse()
        self.assertEqual((self.var/"original"/self.pending.name).read_text(), self.pin+"\n")
        self.assertFalse(self.archive.exists())

    def test_uncertain_fsync_keeps_unpublished_record(self):
        sync = os.fsync

        def fail_after_move(fd):
            if self.archive.exists():
                raise OSError("lost acknowledgment")
            sync(fd)

        with patch.object(os, "fsync", side_effect=fail_after_move):
            self.refuse()
        self.assertEqual(self.archive.read_text(), self.pin+"\n")
        self.assertFalse((self.app/"enable").exists())

    def test_hardlink_or_symlink(self):
        original = self.app/"original"
        os.link(self.pending, original)
        self.refuse()
        self.pending.unlink()
        self.pending.symlink_to(original)
        self.refuse()
        self.assertFalse(self.archive.exists())

    def test_approval_arguments(self):
        self.refuse(self.args[:-2], 2)
        self.refuse(self.args[:4]+self.args[6:], 2)
        self.refuse(self.args+self.args[-2:], 2)
        self.refuse(self.args[:3]+["finish-staged-manual-start"]+self.args[4:], 2)
        self.refuse(["--binary-sha256", "b"*64]+self.args[2:])
        self.assertTrue(self.pending.exists())


if __name__ == "__main__":
    unittest.main()
