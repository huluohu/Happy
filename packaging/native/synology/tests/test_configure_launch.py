"""Synthetic package-user layout; only the owned CLI fixture runs its preflight commands."""
import fcntl
import os
from pathlib import Path
import runpy
import subprocess
import sys
import unittest

import test_lifecycle

HERE = Path(__file__).resolve().parents[1]
COMMAND = HERE/"configure-launch.py"


class ConfigureLaunch(unittest.TestCase):
    def setUp(self):
        f = self.f = test_lifecycle.Lifecycle()
        f.setUp()
        self.addCleanup(f.doCleanups)
        f.install()
        f.enroll()
        self.grant = f.app/"enable"
        self.grant.unlink()
        self.args = ["--binary-sha256", f.digest, "--confirm", "allow-manual-start"]
        self.command = f.base/COMMAND.name
        self.assertNotEqual(self.call(*self.args, tool=COMMAND).returncode, 0)
        self.assertFalse(self.grant.exists())
        # As in test_lifecycle, substitute only the disposable UID and two roots.
        source = COMMAND.read_text().replace('pwd.getpwnam("Happy")', 'pwd.getpwuid(os.getuid())')
        source = source.replace('r"/volume[1-9][0-9]*/@appstore/Happy"', repr(str(f.worker.parents[1])))
        source = source.replace('r"/volume[1-9][0-9]*/@appdata/Happy"', repr(str(f.var)))
        self.command.write_text(source)
        (f.base/"lifecycle.py").write_bytes((HERE/"lifecycle.py").read_bytes())

    def call(self, *args, tool=None, **env):
        return subprocess.run([sys.executable, "-IBS", str(tool or self.command), *args],
                              env=dict(self.f.env, **env), capture_output=True, timeout=10)

    def test_only_an_explicit_grant_after_install_or_upgrade_and_no_start(self):
        f = self.f
        state = (f.app/"state.json").read_bytes()
        for phase in ("install", "upgrade"):
            if phase == "upgrade":
                for hook in ("preupgrade", "preuninst", "postuninst"):
                    self.assertEqual(f.invoke(hook, "UPGRADE"), 0, hook)
                self.assertFalse(self.grant.exists())
                # The incoming, independently pinned payload differs.
                previous = f.digest
                f.worker.write_bytes(f.worker.read_bytes()+b"# second fixture build\n")
                f.digest = test_lifecycle.spk.sha(f.worker.read_bytes())
                for script in f.scripts.iterdir():
                    script.write_text(script.read_text().replace(previous, f.digest))
                for hook in ("preinst", "postinst", "postupgrade"):
                    self.assertEqual(f.invoke(hook, "UPGRADE"), 0, hook)
                self.assertNotEqual(self.call(*self.args).returncode, 0)
                self.assertFalse(self.grant.exists())
                self.args[1] = f.digest
            proc = self.call(*self.args)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn(b"not started", proc.stdout)
            self.assertEqual(self.grant.read_bytes(), (f.digest+"\n").encode())
            self.assertEqual(self.grant.stat().st_mode & 0o777, 0o600)
            self.assertEqual(self.grant.stat().st_nlink, 1)
            runpy.run_path(str(HERE/"lifecycle.py"))["private_inputs"](f.app, f.digest)
            self.assertEqual(f.invoke("status"), 3)
            self.assertFalse((f.app/"worker-started").exists())
            self.assertEqual((f.app/"state.json").read_bytes(), state)

    def test_rejects_automatic_or_ambiguous_grants_and_busy_package(self):
        f = self.f
        for args in ([], self.args[:2], self.args*2, ["--binary-sha256","f"*64,*self.args[2:]]):
            self.assertNotEqual(self.call(*args).returncode, 0)
        for env in (dict(SYNOPKG_PKG_STATUS="UPGRADE"),dict(SYNOPKG_PKGNAME="another")):
            self.assertNotEqual(self.call(*self.args, **env).returncode, 0)
        for folder in (f.var, f.app):
            lock = os.open(folder, os.O_DIRECTORY)
            try:
                fcntl.flock(lock, fcntl.LOCK_EX)
                self.assertNotEqual(self.call(*self.args).returncode, 0)
            finally:
                os.close(lock)
        (f.app/"active").mkdir()
        self.assertNotEqual(self.call(*self.args).returncode, 0)
        self.assertFalse(self.grant.exists())

    def test_preflight_refusal_or_changed_inputs_leave_no_grant(self):
        f = self.f
        for name in ("password-policy.json","management-tls.json","state.json.identity-required",
                     "state.json.identity-pending","access-token","file-folders-enrolled-v1.json",
                     "password-policy.json.swap"):
            path = f.app/name
            old = path.read_bytes() if path.exists() else None
            path.write_bytes(b"{}" if name.endswith(".swap") else b"invalid")
            path.chmod(0o600)
            with self.subTest(name=name):
                self.assertNotEqual(self.call(*self.args).returncode, 0)
                self.assertFalse(self.grant.exists())
                self.assertFalse(any(p.name.startswith(".launch-") for p in f.app.iterdir()))
            if old is not None:
                path.write_bytes(old)
            elif path.exists():
                path.unlink()

    def test_no_replace_even_if_an_unrelated_file_arrives_at_publication(self):
        pending = self.f.app/"pending"
        pending.write_bytes(b"candidate")
        self.grant.write_bytes(b"unrelated")
        directory = os.open(self.f.app, os.O_DIRECTORY)
        try:
            with self.assertRaises(FileExistsError):
                runpy.run_path(str(COMMAND))["publish"](pending, directory)
        finally:
            os.close(directory)
        self.assertEqual(self.grant.read_bytes(), b"unrelated")
        self.assertEqual(pending.read_bytes(), b"candidate")

    def test_preserves_foreign_file_link_and_existing_authorization(self):
        foreign = self.f.base/"user-file"
        foreign.write_bytes(b"original")
        self.grant.symlink_to(foreign)
        self.assertNotEqual(self.call(*self.args).returncode, 0)
        self.assertTrue(self.grant.is_symlink())
        self.assertEqual(foreign.read_bytes(), b"original")
        self.grant.unlink()
        for raw in (b"private note", b"0"*64+b"\n", (self.f.digest+"\n").encode()):
            self.grant.write_bytes(raw)
            self.grant.chmod(0o600)
            before = self.grant.stat()
            self.assertNotEqual(self.call(*self.args).returncode, 0)
            self.assertEqual(self.grant.read_bytes(), raw)
            self.assertTrue(os.path.samestat(before, self.grant.stat()))
