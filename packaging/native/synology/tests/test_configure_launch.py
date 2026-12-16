"""Synthetic package-user layout; only the owned CLI fixture runs its preflight commands."""
import fcntl
import hashlib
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

    def test_precheck_first_library_keeps_package_roots_and_existing_files_intact(self):
        f = self.f
        (f.app/"state.json.lock").touch(mode=0o600)
        valid = f.base/"fresh independent mount"
        state_sibling = f.var/"files"
        target_child = f.worker.parents[1]/"files"
        for root in (valid, state_sibling, target_child):
            root.mkdir(mode=0o700)
            (root/"keep.txt").write_bytes(b"do not touch")
        def check(root):
            return self.call("--binary-sha256", f.digest, "--check-first-library", str(root))
        self.assertIn(b"First library path not confirmed", check(valid).stderr)
        # The physical-mount input is synthetic. The real command still
        # checks path roles, held descriptors, stopped state and existing files.
        staged = f.base/"lifecycle.py"
        raw = staged.read_text().replace("def check_media_mount(app, root):", "def check_media_mount(app, root):\n    return")
        staged.write_text(raw)
        for p in (state_sibling, target_child):
            with self.subTest(root=p.name):
                self.assertEqual(check(p).returncode, 1)
        for path in (self.grant, f.app/".launch-unsettled", f.app/".folders-enrollment-testing",
                     f.app/"file-folders-enrolled-v1.json", f.app/"private-folders-v1",
                     valid/"private-files-v1"):
            path.symlink_to(f.base/"missing")
            with self.subTest(collision=path.name):
                self.assertEqual(check(valid).returncode, 1)
                self.assertTrue(path.is_symlink())
            path.unlink()
        with (f.app/"state.json.lock").open() as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.assertEqual(check(valid).returncode, 1)
        before = {p:p.stat() for p in (f.app/"state.json", valid/"keep.txt", state_sibling/"keep.txt", target_child/"keep.txt")}
        result = check(valid)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, b"first-library-path-checked no-approval-or-reservation\n")
        for p, expected in before.items():
            self.assertEqual((p.stat().st_ino, p.stat().st_ctime_ns), (expected.st_ino, expected.st_ctime_ns))
        self.assertFalse(self.grant.exists())
        self.assertFalse((f.app/"worker-started").exists())
        retained = f.base/"retained original destination"
        staged.write_text(raw.replace("def check_media_mount(app, root):\n    return",
                                      f"def check_media_mount(app, root):\n    root.rename(Path({str(retained)!r}))\n    root.mkdir(mode=0o700)\n    return"))
        result = check(valid)
        self.assertEqual((result.returncode, result.stdout), (1, b""))
        self.assertEqual((retained/"keep.txt").read_bytes(), b"do not touch")
        self.assertFalse(self.grant.exists())

    def test_first_library_maintenance_probe_is_opt_in_and_read_only(self):
        f = self.f
        (f.app/"state.json.lock").touch(mode=0o600)
        media = f.base/"fresh external mount"
        media.mkdir(mode=0o700)
        sentinel = media/"keep.txt"
        sentinel.write_bytes(b"retained")
        files = (f.app/"state.json", f.app/"state.json.lock", sentinel)
        before = [(p.lstat(), p.read_bytes()) for p in files]
        staged = f.base/"lifecycle.py"
        staged.write_text(staged.read_text().replace("def check_media_mount(app, root):",
                          "def check_media_mount(app, root):\n    return"))
        command = self.command.read_text()
        fixture = '''
import errno
import struct
from types import SimpleNamespace

class TestStatx:
    def __init__(self):
        self.calls = 0

    def __call__(self, fd, path, flags, mask, result):
        self.calls += 1
        assert path == b"" and flags == 0x1000 and mask == 0x4100
        st = os.fstat(fd)
        assert os.path.samestat(st, os.stat(os.environ["FIXTURE_MEDIA"]))
        selected = os.environ["FIXTURE_STATX"]
        if selected in ("blocked", "unimplemented"):
            ctypes.set_errno(errno.EPERM if selected == "blocked" else errno.ENOSYS)
            return -1
        struct.pack_into("=I", result, 0, 0x1100 if selected == "legacy" else 0x4100)
        struct.pack_into("=Q", result, 0x20, st.st_ino + (selected == "other_inode"))
        struct.pack_into("=IIQ", result, 0x88, os.major(st.st_dev), os.minor(st.st_dev),
                         64423 + (selected == "changed" and self.calls > 1))
        return 0

def fixture_lib(*args, **kwargs):
    if os.environ["FIXTURE_STATX"] == "no_libc":
        return SimpleNamespace()
    return SimpleNamespace(statx=fixture_statx)

fixture_statx = TestStatx()
ctypes.CDLL = fixture_lib

'''
        self.assertEqual(command.count('if __name__ == "__main__":'), 1)
        self.command.write_text(command.replace('if __name__ == "__main__":',
                                                fixture+'if __name__ == "__main__":'))
        opts = ("--binary-sha256", f.digest, "--check-first-library", str(media))
        def probe(mode, *extra):
            return self.call(*opts, *extra, FIXTURE_MEDIA=str(media), FIXTURE_STATX=mode)
        result = probe("no_libc")
        self.assertEqual((result.returncode, result.stdout),
                         (0, b"first-library-path-checked no-approval-or-reservation\n"))
        flag = "--check-maintenance-capability"
        for mode, message in (
            ("legacy", b"external-library-unique-mount-id-unavailable"),
            ("unimplemented", b"external-library-unique-mount-id-unavailable"),
            ("blocked", b"external-library-maintenance-capability-unconfirmed"),
            ("no_libc", b"external-library-maintenance-capability-unconfirmed"),
            ("other_inode", b"external-library-maintenance-capability-unconfirmed"),
            ("changed", b"external-library-maintenance-capability-unconfirmed"),
        ):
            with self.subTest(mode=mode):
                result = probe(mode, flag)
                self.assertEqual((result.returncode, result.stdout), (1, b""))
                self.assertIn(message, result.stderr)
        result = probe("valid", flag)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, b"first-library-path-checked no-approval-or-reservation\n"
                         b"external-library-unique-mount-id-available no-maintenance-approval\n")
        self.assertEqual(probe("valid", flag, flag).returncode, 2)
        wrong = self.call("--binary-sha256", f.digest, "--confirm", "allow-manual-start", flag)
        self.assertEqual(wrong.returncode, 2)
        for p, (identity, data) in zip(files, before):
            self.assertEqual((p.lstat().st_ino, p.lstat().st_ctime_ns), (identity.st_ino, identity.st_ctime_ns))
            self.assertEqual(p.read_bytes(), data)
        self.assertEqual(os.listdir(media), ["keep.txt"])
        self.assertFalse(self.grant.exists())
        self.assertFalse((f.app/"worker-started").exists())

    def test_existing_external_registration_still_must_match_canonical_bytes(self):
        from unittest.mock import patch

        root = self.f.base / "user <files>"
        root.mkdir(mode=0o700)
        manifest = self.f.registration(root)
        literal = manifest.read_bytes()
        canonical = literal.replace(b"<", br"\u003c").replace(b">", br"\u003e")
        enrolled_media = runpy.run_path(str(HERE/"lifecycle.py"))["enrolled_media"]

        class ReachedVerifiedStore(Exception):
            pass

        def verified_store(*args, **kwargs):
            self.assertEqual(args[1], root)
            raise ReachedVerifiedStore

        # Stop at the existing mount guard without reading a real library.
        with patch.dict(enrolled_media.__globals__, launch_store=verified_store):
            manifest.write_bytes(canonical)
            with self.assertRaises(ReachedVerifiedStore):
                enrolled_media(self.f.app, self.f.worker.parents[1], None)
            for alternate in (literal, canonical + b"\n"):
                manifest.write_bytes(alternate)
                with self.assertRaises(ValueError):
                    enrolled_media(self.f.app, self.f.worker.parents[1], None)

    def interrupted_status(self):
        f = self.f
        self.assertEqual(self.call(*self.args).returncode, 0)
        self.addCleanup(f.invoke, "stop")
        self.assertEqual(f.invoke("start"), 0)
        script = f.scripts/"start-stop-status"
        source = script.read_text()
        try:
            # Lose only this status caller after the real owned monitor answered.
            script.write_text(source.replace("                result.unlink()", "                os._exit(45)"))
            self.assertEqual(f.invoke("status"), 45)
        finally:
            script.write_text(source)
        receipt, = (f.app/"active").iterdir()
        self.assertRegex(receipt.name, r"^running-[0-9a-f]{32}$")
        self.inspect = [*self.args[:-1], "inspect-status-reply"]
        checked = self.call(*self.inspect)
        self.assertEqual(checked.returncode, 0, checked.stderr)
        self.assertRegex(checked.stdout, rb"^status-reply [0-9a-f]{64}\n$")
        self.retire = [*self.args[:-1], "retire-status-reply", "--status-sha256", checked.stdout.split()[1].decode()]
        return receipt

    def test_status_reply_recovery_keeps_same_worker_and_authorization(self):
        receipt = self.interrupted_status()
        f = self.f
        before = {p:p.read_bytes() for p in f.app.iterdir() if p.is_file()}
        active = receipt.parent.stat()
        self.assertEqual(f.invoke("status"), 4)
        self.assertEqual(self.call(*self.inspect).stdout.split()[1].decode(), self.retire[-1])
        self.assertTrue(receipt.exists())
        self.assertEqual(self.call(*self.retire).returncode, 0)
        self.assertEqual(list(receipt.parent.iterdir()), [])
        self.assertTrue(os.path.samestat(active, receipt.parent.lstat()))
        self.assertEqual({p:p.read_bytes() for p in f.app.iterdir() if p.is_file()}, before)
        self.assertNotEqual(self.call(*self.retire).returncode, 0)
        self.assertEqual(f.invoke("status"), 0)
        self.assertEqual((f.app/"worker-started").read_bytes(), b"worker\n")

    def test_status_reply_refuses_callback_pending_stop_and_replaced_receipt(self):
        receipt = self.interrupted_status()
        f = self.f
        def refuse(*args, **env):
            original = receipt.lstat()
            self.assertNotEqual(self.call(*args, **env).returncode, 0)
            self.assertTrue(os.path.samestat(original, receipt.lstat()))
        refuse(*self.retire[:-2])
        refuse(*self.retire, *self.retire[-2:])
        refuse(*self.retire[:-1], "0"*64)
        refuse(*self.retire, SYNOPKG_PKG_STATUS="STOP")
        refuse("--binary-sha256", "0"*64, *self.retire[2:])
        fd = os.open(f.var, os.O_DIRECTORY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            refuse(*self.inspect)
            refuse(*self.retire)
        finally:
            os.close(fd)
        pending = f.app/("stopped-"+"f"*32)
        pending.mkdir(0o700)
        try:
            refuse(*self.retire)
        finally:
            pending.rmdir()
        replacement = f.base/"replacement-reply"
        replacement.touch(mode=0o600)
        replacement.replace(receipt)
        refuse(*self.retire)
        self.assertEqual(f.invoke("stop"), 0)
        self.assertEqual((f.app/"worker-started").read_bytes(), b"worker\n")

    def test_status_reply_prior_review_never_crosses_installations(self):
        receipt = self.interrupted_status()
        other = ConfigureLaunch()
        self.addCleanup(other.doCleanups)
        other.setUp()
        different = other.interrupted_status()
        # Same program and even the same reply name are insufficient.
        other_reply = different.rename(different.with_name(receipt.name))
        self.assertNotEqual(other.call(*self.retire).returncode, 0)
        self.assertTrue(other_reply.exists() and receipt.exists())
        self.assertEqual(self.call(*self.retire).returncode, 0)
        self.assertEqual(self.f.invoke("status"), 0)

    def test_status_reply_inactive_marker_is_not_authority(self):
        receipt = self.interrupted_status()
        self.assertEqual(self.f.invoke("stop"), 0)
        receipt.parent.mkdir(0o700)
        receipt.touch(mode=0o600)
        self.assertNotEqual(self.call(*self.inspect).returncode, 0)
        self.assertNotEqual(self.call(*self.retire).returncode, 0)
        self.assertTrue(receipt.exists())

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

    def test_abrupt_exit_after_publish_leaves_only_reviewed_grant_for_backup(self):
        f = self.f
        (f.app/"state.json.lock").touch(mode=0o600)
        original = {p.name: (p.stat().st_ino, p.read_bytes()) for p in f.app.iterdir()}
        source = self.command.read_text()
        marker = "                publish(pending, directory)\n"
        self.assertEqual(source.count(marker), 1)
        # No unwind: neither context managers nor atexit handlers run.
        self.command.write_text(source.replace(marker,
            '                prior = pending.stat()\n'
            '                print(f"{prior.st_dev}:{prior.st_ino}", flush=True)\n' +
            marker + '                os._exit(79)\n'))
        result = self.call(*self.args)
        self.assertEqual(result.returncode, 79, result.stderr)
        self.command.write_text(source)
        grant = self.grant.lstat()
        key = f"{grant.st_dev}:{grant.st_ino}"
        self.assertEqual(result.stdout, (key+"\n").encode())
        self.assertEqual((grant.st_mode & 0o7777, grant.st_nlink, grant.st_uid), (0o600, 1, os.getuid()))
        self.assertEqual(self.grant.read_bytes(), (f.digest+"\n").encode())
        finish = [*self.args[:-1], "finish-manual-start", "--grant-id", key]
        self.assertEqual(self.call(*finish).returncode, 0)
        self.assertTrue(os.path.samestat(grant, self.grant.lstat()))
        self.assertEqual(set(os.listdir(f.app)), set(original) | {"enable"})
        self.assertEqual(self.call(*self.args[:-1], "revoke-manual-start").returncode, 0)
        self.assertEqual({p.name: (p.stat().st_ino, p.read_bytes()) for p in f.app.iterdir()}, original)
        self.assertEqual(f.invoke("status"), 3)

    def after_grant(self, line, *, resume=False):
        if resume:
            pending, args = self.interrupted_grant()
            before = pending.lstat()
        else:
            args = self.args
        source = self.command.read_text()
        anchor = "                publish(pending, directory)\n"
        self.assertEqual(source.count(anchor), 1)
        self.command.write_text(source.replace(anchor, anchor+"                "+line+"\n"))
        try:
            result = self.call(*args)
        finally:
            self.command.write_text(source)
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertEqual(result.stdout, b"")
        self.assertFalse((self.f.app/"worker-started").exists())
        if resume:
            self.assertTrue(os.path.samestat(before, self.grant.lstat()))

    def test_fresh_grant_cannot_confirm_a_truncated_published_inode(self):
        self.after_grant('(app/"enable").write_bytes(b"partial")')
        self.assertEqual(self.grant.read_bytes(), b"partial")
        self.assertEqual(self.f.invoke("start"), 4)
        self.assertFalse((self.f.app/"worker-started").exists())

    def test_finished_grant_cannot_confirm_changed_mode_after_publication(self):
        self.after_grant('(app/"enable").chmod(0o644)', resume=True)
        self.assertEqual(self.grant.stat().st_mode & 0o777, 0o644)
        self.assertEqual(self.grant.read_text(), self.f.digest+"\n")

    def test_unconfirmed_post_publish_registration_keeps_the_original_grant(self):
        f = self.f
        reg = f.registration()
        replacement = f.base/"replacement"
        replacement.write_bytes(reg.read_bytes())
        replacement.chmod(0o600)
        self.after_grant('Path('+repr(str(replacement))+').replace(app/"file-folders-enrolled-v1.json")',
                         resume=True)
        self.assertEqual(self.grant.read_text(), f.digest+"\n")
        self.assertEqual(self.call(*self.args).returncode, 1)
        before = self.grant.stat()
        args = [*self.args[:-1], "finish-manual-start", "--grant-id", f"{before.st_dev}:{before.st_ino}"]
        self.assertEqual(self.call(*args).returncode, 0)
        self.assertTrue(os.path.samestat(before, self.grant.stat()))
        self.assertEqual(f.invoke("status"), 3)

    def test_grant_replaced_during_checks_is_not_published_or_removed(self):
        source = self.command.read_text()
        marker = '                hooks["check_start_inputs"](app, exe)\n'
        self.assertEqual(source.count(marker), 1)
        self.command.write_text(source.replace(marker, marker +
            '                pending.unlink()\n'
            '                pending.write_bytes(b"unrelated")\n'))
        self.assertEqual(self.call(*self.args).returncode, 1)
        self.assertFalse(os.path.lexists(self.grant))
        pending, = self.f.app.glob(".launch-*")
        self.assertEqual(pending.read_bytes(), b"unrelated")

    def interrupted_grant(self):
        (self.f.app/"state.json.lock").touch(mode=0o600)
        source = self.command.read_text()
        marker = "                publish(pending, directory)\n"
        self.assertEqual(source.count(marker), 1)
        self.command.write_text(source.replace(marker, "                os._exit(78)\n"+marker))
        result = self.call(*self.args)
        self.command.write_text(source)
        self.assertEqual(result.returncode, 78, result.stderr)
        self.assertFalse(self.grant.exists())
        pending, = self.f.app.glob(".launch-*")
        before = pending.lstat()
        self.assertEqual(pending.read_bytes(), (self.f.digest+"\n").encode())
        return pending, [*self.args[:-1], "finish-staged-manual-start", "--grant-id",
                         f"{before.st_dev}:{before.st_ino}"]

    def test_upgrade_preserves_interrupted_grant_for_original_binary(self):
        f = self.f
        pending, args = self.interrupted_grant()
        before = pending.lstat()
        state = (f.app/"state.json").read_bytes()
        next_bytes = f.worker.read_bytes()+b"# new package\n"
        next_pin = test_lifecycle.spk.sha(next_bytes)
        for hook in ("preupgrade", "preinst", "postinst", "postupgrade"):
            script = f.scripts/hook
            script.write_text(script.read_text().replace(f.digest, next_pin))
        for hook in ("preupgrade", "preuninst"):
            with self.subTest(hook=hook):
                attempt = subprocess.run([f.scripts/hook], env=dict(f.env, SYNOPKG_PKG_STATUS="UPGRADE"),
                                         capture_output=True, timeout=3)
                self.assertEqual(attempt.returncode, 4)
                self.assertEqual(attempt.stdout, b"")
                self.assertIn(b"review the pending manual launch", attempt.stderr)
                self.assertTrue(os.path.samestat(pending.lstat(), before))
                self.assertEqual(pending.read_bytes(), (f.digest+"\n").encode())
                self.assertFalse(self.grant.exists())
        self.assertEqual(f.invoke("preuninst", "UNINSTALL"), 0)
        self.assertNotEqual(self.call("--binary-sha256", next_pin, *args[2:]).returncode, 0)

        # Only the operator, still using the old package and original review,
        # elects to finish and then withdraw the launch grant while stopped.
        self.assertEqual(self.call(*args).returncode, 0)
        self.assertTrue(os.path.samestat(before, self.grant.stat()))
        self.assertEqual(self.call(*self.args[:-1], "revoke-manual-start").returncode, 0)
        for hook in ("preupgrade", "preuninst", "postuninst", "preinst"):
            self.assertEqual(f.invoke(hook, "UPGRADE"), 0, hook)
        f.worker.write_bytes(next_bytes)
        for hook in ("postinst", "postupgrade"):
            self.assertEqual(f.invoke(hook, "UPGRADE"), 0, hook)
        self.assertFalse(self.grant.exists())
        new_args = ["--binary-sha256", next_pin, *self.args[2:]]
        self.assertEqual(self.call(*new_args).returncode, 0)
        self.assertEqual(self.grant.read_text(), next_pin+"\n")
        self.assertEqual((f.app/"state.json").read_bytes(), state)
        self.assertFalse((f.app/"worker-started").exists())

    def test_upgrade_rechecks_pending_slot_after_media_review(self):
        f = self.f
        self.assertEqual(self.call(*self.args).returncode, 0)
        grant = self.grant.lstat()
        (f.app/"state.json.lock").touch(mode=0o600)
        self.assertEqual(f.invoke("preupgrade"), 0)
        script = f.scripts/"preuninst"
        source = script.read_text()
        line = "                check_outgoing_media(app, target, pin, state)\n"
        self.assertEqual(source.count(line), 1)
        script.write_text(source.replace(line, line+
            '                (app/".launch-incomplete").write_bytes(b"unknown")\n'))
        self.assertEqual(f.invoke("preuninst", "UPGRADE"), 4)
        self.assertTrue(os.path.samestat(grant, self.grant.lstat()))
        self.assertEqual((f.app/".launch-incomplete").read_bytes(), b"unknown")
        self.assertEqual(f.invoke("preuninst", "UNINSTALL"), 0)
        self.assertFalse((f.app/"worker-started").exists())

    def test_retry_after_interruption_cannot_bypass_staged_grant(self):
        pending, args = self.interrupted_grant()
        original = pending.lstat()
        data = pending.read_bytes()
        result = self.call(*self.args)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn(b"finish-staged-manual-start", result.stderr)
        self.assertFalse(os.path.lexists(self.grant))
        self.assertEqual(list(self.f.app.glob(".launch-*")), [pending])
        self.assertTrue(os.path.samestat(original, pending.lstat()))
        self.assertEqual(pending.read_bytes(), data)
        approved = self.call(*args)
        self.assertEqual(approved.returncode, 0, approved.stderr)
        self.assertTrue(os.path.samestat(original, self.grant.lstat()))
        self.assertFalse(list(self.f.app.glob(".launch-*")))
        self.assertEqual(self.f.invoke("status"), 3)

    def test_enrollment_stage_blocks_grant_and_finish_but_not_revocation(self):
        app = self.f.app
        marker = app/".folders-enrollment-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        marker.write_bytes(b"complete")
        self.assertEqual(self.call(*self.args).returncode, 1)
        self.assertFalse(self.grant.exists())
        self.assertFalse(list(app.glob(".launch-*")))
        marker.unlink()
        (app/"state.json.lock").touch(mode=0o600)
        self.assertEqual(self.call(*self.args).returncode, 0)
        original = self.grant.stat()
        marker.symlink_to("missing")
        finish = [*self.args[:-1], "finish-manual-start", "--grant-id",
                  f"{original.st_dev}:{original.st_ino}"]
        self.assertEqual(self.call(*finish).returncode, 1)
        self.assertTrue(os.path.samestat(original, self.grant.stat()))
        self.assertEqual(self.call(*self.args[:-1], "revoke-manual-start").returncode, 0)
        self.assertFalse(self.grant.exists())
        self.assertTrue(marker.is_symlink())

    def test_unpublished_enrollment_blocks_staged_grant(self):
        pending, args = self.interrupted_grant()
        marker = self.f.app/(".folders-enrollment-"+"a"*32)
        marker.touch(mode=0o600)
        before = pending.lstat()
        self.assertEqual(self.call(*args).returncode, 1)
        self.assertTrue(os.path.samestat(before, pending.lstat()))
        self.assertFalse(self.grant.exists())
        self.assertTrue(marker.exists())

    def test_late_foreign_pending_prevents_fresh_publication(self):
        marker = '                hooks["check_start_inputs"](app, exe)\n'
        source = self.command.read_text()
        self.assertEqual(source.count(marker), 1)
        self.command.write_text(source.replace(marker, marker +
            '                (app/".launch-other123").write_bytes(b"unrelated")\n'))
        result = self.call(*self.args)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertFalse(os.path.lexists(self.grant))
        other = self.f.app/".launch-other123"
        self.assertEqual(list(self.f.app.glob(".launch-*")), [other])
        self.assertEqual(other.read_bytes(), b"unrelated")

    def test_finish_staged_grant_after_abrupt_exit_before_publish(self):
        f = self.f
        pending, args = self.interrupted_grant()
        before = pending.lstat()
        original = {p.name: (p.stat().st_ino, p.read_bytes()) for p in f.app.iterdir() if p != pending}
        result = self.call(*args)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(b"not started", result.stdout)
        self.assertTrue(os.path.samestat(before, self.grant.lstat()))
        self.assertEqual(self.grant.read_bytes(), (f.digest+"\n").encode())
        self.assertEqual(self.call(*args).returncode, 1)
        self.assertEqual({p.name: (p.stat().st_ino, p.read_bytes()) for p in f.app.iterdir()
                          if p != self.grant}, original)
        self.assertEqual(f.invoke("status"), 3)

    def test_finish_staged_grant_requires_explicit_current_private_approval(self):
        f = self.f
        pending, args = self.interrupted_grant()
        original = pending.lstat()
        def refused(argv=args):
            before = pending.read_bytes()
            self.assertEqual(self.call(*argv).returncode, 1)
            self.assertTrue(os.path.samestat(original, pending.lstat()))
            self.assertEqual(pending.read_bytes(), before)
            self.assertFalse(os.path.lexists(self.grant))
        self.assertEqual(self.call(*args[:-2]).returncode, 2)
        self.assertEqual(self.call(*args, *args[-2:]).returncode, 2)
        refused([*args[:-1], "1:1"])
        refused([*self.args[:-1], "finish-manual-start", *args[-2:]])
        with (f.app/"state.json.lock").open("rb") as lock:
            fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
            refused()
        stale = f.app/".launch-another1"
        stale.touch(mode=0o600)
        refused()
        stale.unlink()
        pending.chmod(0o644)
        refused()
        pending.chmod(0o600)
        pending.write_bytes(b"truncated")
        refused()
        pending.write_text(f.digest+"\n")
        (f.app/"management-ca.pem").write_text("changed")
        refused()
        (f.app/"management-ca.pem").write_text("fixture")
        (f.app/"state.json.lock").unlink()
        refused()

    def test_finish_staged_grant_preserves_competitor_and_replaced_input(self):
        f = self.f
        pending, args = self.interrupted_grant()
        source = self.command.read_text()
        marker = '                hooks["check_start_inputs"](app, exe)\n'
        self.assertEqual(source.count(marker), 1)
        self.command.write_text(source.replace(marker, marker +
            '                (app/"enable").write_bytes(b"foreign")\n'))
        self.assertEqual(self.call(*args).returncode, 1)
        self.assertEqual(self.grant.read_bytes(), b"foreign")
        self.assertEqual(pending.read_text(), f.digest+"\n")
        self.grant.unlink()
        prior = pending.lstat()
        self.command.write_text(source.replace(marker, marker +
            '                pending.unlink()\n'
            '                pending.write_text(pin+"\\n")\n'))
        self.assertEqual(self.call(*args).returncode, 1)
        self.assertFalse(os.path.lexists(self.grant))
        self.assertFalse(os.path.samestat(prior, pending.lstat()))
        self.assertEqual(pending.read_text(), f.digest+"\n")

    def test_finish_existing_grant_after_late_sync_failure(self):
        f = self.f
        finish = [*self.args[:-1], "finish-manual-start"]
        self.assertEqual(self.call(*finish, "--grant-id", "1:1").returncode, 1)
        self.assertFalse(self.grant.exists())
        # Interrupt the original publish after no-replace, before directory sync.
        source = self.command.read_text()
        marker = "                publish(pending, directory)\n"
        self.assertEqual(source.count(marker), 1)
        self.command.write_text(source.replace(marker, marker + '                raise OSError("fixture")\n'))
        self.assertEqual(self.call(*self.args).returncode, 1)
        self.command.write_text(source)
        original = self.grant.stat()
        self.assertEqual(self.call(*self.args).returncode, 1)
        self.assertEqual(self.call(*finish).returncode, 2)
        finish.extend(["--grant-id", f"{original.st_dev}:{original.st_ino}"])
        self.assertEqual(self.call(*finish).returncode, 1)  # Missing state lock, no implicit creation.
        (f.app/"state.json.lock").touch(mode=0o600)
        for _ in range(2):
            result = self.call(*finish)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn(b"existing", result.stdout)
            self.assertTrue(os.path.samestat(original, self.grant.stat()))
            self.assertEqual(self.grant.read_text(), f.digest + "\n")
        self.assertFalse((f.app/"worker-started").exists())
        self.assertEqual(f.invoke("status"), 3)

    def assert_competing_finish_refused(self, finish, before):
        f = self.f
        pending = f.app/".launch-abc12345"
        result = self.call(*finish)
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertEqual(result.stdout, b"")
        self.assertTrue(os.path.samestat(before, self.grant.stat()))
        self.assertEqual(self.grant.read_text(), f.digest+"\n")
        self.assertEqual(pending.read_bytes(), b"other")
        self.assertEqual(f.invoke("status"), 3)
        self.assertFalse((f.app/"worker-started").exists())

    def test_finish_existing_keeps_unconfirmed_competing_publication(self):
        (self.f.app/"state.json.lock").touch(mode=0o600)
        self.after_grant('(app/".launch-abc12345").write_bytes(b"other")')
        before = self.grant.stat()
        finish = [*self.args[:-1], "finish-manual-start", "--grant-id", f"{before.st_dev}:{before.st_ino}"]
        self.assert_competing_finish_refused(finish, before)
        # Explicitly revoking the exact live grant remains possible; the
        # second file is neither an authorization nor ours to dispose of.
        self.assertEqual(self.call(*self.args[:-1], "revoke-manual-start").returncode, 0)
        self.assertFalse(self.grant.exists())
        self.assertEqual((self.f.app/".launch-abc12345").read_bytes(), b"other")

    def test_finish_existing_rechecks_pending_slot_after_sync(self):
        (self.f.app/"state.json.lock").touch(mode=0o600)
        self.assertEqual(self.call(*self.args).returncode, 0)
        before = self.grant.stat()
        finish = [*self.args[:-1], "finish-manual-start", "--grant-id", f"{before.st_dev}:{before.st_ino}"]
        self.assertEqual(self.call(*finish).returncode, 0)
        source = self.command.read_text()
        marker = "                    os.fsync(directory)\n                    reviewed()\n"
        self.assertEqual(source.count(marker), 1)
        self.command.write_text(source.replace(marker, "                    os.fsync(directory)\n"
            '                    (app/".launch-abc12345").write_bytes(b"other")\n'
            "                    reviewed()\n"))
        self.assert_competing_finish_refused(finish, before)

    def test_finish_will_not_create_repair_or_replace_any_grant(self):
        f = self.f
        finish = [*self.args[:-1], "finish-manual-start"]
        self.assertEqual(self.call(*self.args).returncode, 0)
        original = self.grant.stat()
        finish.extend(["--grant-id", f"{original.st_dev}:{original.st_ino}"])
        (f.app/"state.json.lock").touch(mode=0o600)
        def refused():
            before = self.grant.read_bytes()
            self.assertEqual(self.call(*finish).returncode, 1)
            self.assertEqual(self.grant.read_bytes(), before)
            self.assertTrue(os.path.samestat(original, self.grant.stat()))
        self.grant.write_text("0"*64+"\n")
        refused()
        self.grant.write_text(f.digest+"\n")
        self.grant.chmod(0o644)
        refused()
        self.grant.chmod(0o600)
        (f.app/"management-ca.pem").write_text("changed")
        refused()
        (f.app/"management-ca.pem").write_text("fixture")
        (f.app/"active").mkdir()
        refused()
        self.assertEqual(list((f.app/"active").iterdir()), [])

    def test_authorization_blocks_during_local_maintenance_and_registration_change(self):
        f = self.f
        lock = f.app/"state.json.lock"
        lock.touch(mode=0o600)
        with lock.open("rb") as file:
            fcntl.flock(file.fileno(), fcntl.LOCK_EX)
            self.assertEqual(self.call(*self.args).returncode, 1)
            self.assertFalse(self.grant.exists())
        # A registration discovered only after input checks is not the
        # reviewed initial selection, even when valid as a single volume.
        changed = f.app/"file-folders-enrolled-v1.json"
        marker = '                hooks["check_start_inputs"](app, exe)\n'
        source = self.command.read_text()
        self.assertEqual(source.count(marker), 1)
        registration = ('{"store":"fs-'+"0"*32+'","owner":"'+"1"*64+'","epoch":"'+"2"*64+'"}')
        self.command.write_text(source.replace(marker, marker +
            '                (app/"file-folders-enrolled-v1.json").write_text('+repr(registration)+')\n'))
        self.assertEqual(self.call(*self.args).returncode, 1)
        self.assertEqual(changed.read_text(), registration)
        self.assertFalse(self.grant.exists())
        self.command.write_text(source)
        self.assertEqual(self.call(*self.args).returncode, 0)

    def stopped_library(self):
        f = self.f
        disk = f.base/"user disk"
        disk.mkdir(mode=0o700)
        store = disk/"private-files-v1"
        store.mkdir(mode=0o700)
        index = store/"index.json"
        index.write_bytes(b"fs-"+b"a"*32)
        index.chmod(0o600)
        registration = f.registration(disk)
        lock = f.app/"state.json.lock"
        lock.touch(mode=0o600)
        args = [*self.args[:-1], "inspect-stopped-library", "--registration-sha256",
                hashlib.sha256(registration.read_bytes()).hexdigest()]
        reply = f.base/"upgrade-check"
        reply.write_bytes(b'{"status":"verified","receipt":"' + b"1"*64 + b'"}\n')
        self.assertEqual(self.call(*args).returncode, 1)  # Not actually mounted.
        lifecycle = f.base/"lifecycle.py"
        source = lifecycle.read_text()
        point = "    check_media_mount(app, root)\n"
        self.assertEqual(source.count(point), 1)
        lifecycle.write_text(source.replace(point, "    assert root == Path("+repr(str(disk))+")\n"))
        return args, lock, reply, index

    def test_enrollment_stage_keeps_read_only_inventory_available(self):
        args, _, _, _ = self.stopped_library()
        marker = self.f.app/".folders-enrollment-incomplete"
        marker.touch()
        result = self.call(*args)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(marker.exists())
        self.assertFalse(self.grant.exists())

    def test_inspect_stopped_library_only_for_approved_registration(self):
        args, lock, reply, index = self.stopped_library()
        f = self.f

        def snapshot():
            return {p: (p.stat().st_ino, p.stat().st_ctime_ns, p.read_bytes())
                    for p in [*f.app.iterdir(), index]}

        before = snapshot()
        for _ in range(2):
            result = self.call(*args)
            self.assertEqual((result.returncode, result.stderr), (0, b""))
            self.assertEqual(result.stdout, b"stopped-library-inventory "+b"1"*64+b"\n")
        for invalid in (args[:-2], args+args[-2:], args[:-1]+["0"*64], self.args+args[-2:],
                        args+["--grant-id","1:2"], args[:1]+["0"*64]+args[2:]):
            result = self.call(*invalid)
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse(result.stdout)
        for invalid in (b"", b'{"status":"media_unverified"}\n',
                        b'{"status":"verified","receipt":"short"}\n', reply.read_bytes()*2):
            reply.write_bytes(invalid)
            result = self.call(*args)
            self.assertEqual((result.returncode, result.stdout), (1, b""))
        self.assertEqual(before, snapshot())

    def test_inspect_stopped_library_refuses_busy_or_changed_inputs(self):
        args, lock, reply, index = self.stopped_library()
        f = self.f

        def refused():
            result = self.call(*args)
            self.assertEqual((result.returncode, result.stdout), (1, b""))
            self.assertFalse((f.app/"worker-started").exists())

        with lock.open("rb") as held:
            fcntl.flock(held.fileno(), fcntl.LOCK_EX)
            refused()
        lock.unlink()
        refused()
        self.assertFalse(lock.exists())
        lock.touch(mode=0o600)
        for path in (self.grant, f.app/".launch-12345678", f.app/"active"):
            path.write_bytes((f.digest+"\n").encode())
            refused()
            self.assertEqual(path.read_bytes(), (f.digest+"\n").encode())
            path.unlink()
        self.assertEqual(self.call(*args).returncode, 0)
        source = self.command.read_text()
        point = '                    receipt = inspect_inventory(exe, app, registration_pin)\n'
        self.assertEqual(source.count(point), 1)
        for path in (index, f.app/"file-folders-enrolled-v1.json", f.app/"state.json"):
            replacement = f.base/"replacement"
            replacement.write_bytes(path.read_bytes())
            replacement.chmod(0o600)
            identity = replacement.stat()
            self.command.write_text(source.replace(point, point+
                f'                    Path({str(replacement)!r}).replace({str(path)!r})\n'))
            refused()
            self.assertTrue(os.path.samestat(identity, path.stat()))
            self.assertFalse(self.grant.exists())

    def check_authorized_store(self, *, finish):
        f = self.f
        (f.app/"state.json.lock").touch(mode=0o600)
        disk = f.base/"user disk"
        disk.mkdir(mode=0o700)
        registration = f.registration(disk)
        raw = registration.read_bytes()
        store = disk/"private-files-v1"
        store.mkdir(mode=0o700)
        index = store/"index.json"
        index.write_bytes(b"fs-"+b"a"*32)
        index.chmod(0o600)
        self.assertEqual(self.call(*self.args).returncode, 1)  # Local directory is not a mounted disk.
        self.assertFalse(self.grant.exists())
        lifecycle = f.base/"lifecycle.py"
        point = "    check_media_mount(app, root)\n"
        source = lifecycle.read_text()
        self.assertEqual(source.count(point), 1)
        # Substitute the mount observation in this disposable fixture only.
        source = source.replace(point, "    assert root == Path("+repr(str(disk))+")\n")
        lifecycle.write_text(source)
        args = self.args
        if finish:
            self.assertEqual(self.call(*args).returncode, 0)
            granted = self.grant.stat()
            args = [*args[:-1], "finish-manual-start", "--grant-id", f"{granted.st_dev}:{granted.st_ino}"]
        point = '    return ["--require-enrolled-media-root="+path]\n'
        self.assertEqual(source.count(point), 1)
        replace = ('    (store/"replacement").replace(store/"index.json")\n' if finish else
                   '    root.rename(root.with_name("checked"))\n'
                   '    root.with_name("replacement").rename(root)\n')
        if finish:
            candidate = store/"replacement"
        else:
            alternate = disk.with_name("replacement")
            alternate.mkdir(mode=0o700)
            (alternate/store.name).mkdir(mode=0o700)
            candidate = alternate/store.name/index.name
        candidate.write_bytes(index.read_bytes())
        candidate.chmod(0o600)
        replaced = candidate.stat()
        lifecycle.write_text(source.replace(point, replace+point))
        proc = self.call(*args)
        self.assertTrue(os.path.samestat(replaced, index.stat()))
        self.assertEqual(proc.returncode, 1)
        self.assertEqual(proc.stdout, b"")
        self.assertEqual(registration.read_bytes(), raw)
        if finish:
            self.assertTrue(os.path.samestat(granted, self.grant.stat()))
        else:
            self.assertFalse(self.grant.exists())
            self.assertFalse(list(f.app.glob(".launch-*")))
        lifecycle.write_text(source)
        self.assertEqual(self.call(*args).returncode, 0)
        self.assertEqual(self.grant.read_text(), f.digest+"\n")
        self.assertFalse((f.app/"worker-started").exists())

    def test_library_lease_excludes_grant_publication_and_finish(self):
        _, _, _, index = self.stopped_library()
        store = index.parent
        held = os.open(store, os.O_DIRECTORY | os.O_RDONLY)
        self.addCleanup(os.close, held)

        def busy(args):
            before = {p: (p.stat().st_ino, p.stat().st_ctime_ns, p.read_bytes())
                      for p in (*self.f.app.iterdir(), index)}
            fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)  # backup-pair hold(store)
            try:
                reply = self.call(*args)
                self.assertEqual((reply.returncode, reply.stdout), (1, b""))
                self.assertEqual({p: (p.stat().st_ino, p.stat().st_ctime_ns, p.read_bytes())
                                  for p in (*self.f.app.iterdir(), index)}, before)
            finally:
                fcntl.flock(held, fcntl.LOCK_UN)

        busy(self.args)
        pending, args = self.interrupted_grant()
        original = pending.stat()
        busy(args)
        self.assertEqual(self.call(*args).returncode, 0)
        self.assertTrue(os.path.samestat(self.grant.stat(), original))
        finish = [*self.args[:-1], "finish-manual-start", *args[-2:]]
        busy(finish)
        self.assertEqual(self.call(*finish).returncode, 0)
        fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
        self.assertEqual(self.call(*self.args[:-1], "revoke-manual-start").returncode, 0)
        self.assertFalse(self.grant.exists())
        self.assertFalse((self.f.app/"worker-started").exists())

    def test_library_lease_spans_grant_publication_and_sync(self):
        _, _, _, index = self.stopped_library()
        source = self.command.read_text()
        before = "                publish(pending, directory)\n"
        after = "                reviewed(published=published)\n"
        self.assertEqual((source.count(before), source.count(after)), (1, 1))
        probe = f"""                probe = os.open({str(index.parent)!r}, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    fcntl.flock(probe, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    pass
                else:
                    raise AssertionError("store is not locked")
                finally:
                    os.close(probe)
"""
        self.command.write_text(source.replace(before, probe+before).replace(after, probe+after))
        # The catalog reader must see contention, not inherit the store handle.
        script = self.f.worker.read_text()
        marker = "data=sys.stdin.buffer.read()"
        self.assertEqual(script.count(marker), 1)
        check = f"""import fcntl,os
path = bytes.fromhex("{os.fsencode(index.parent).hex()}")
for entry in os.listdir("/proc/self/fd"):
    try:
        assert not os.path.samestat(os.stat(path), os.fstat(int(entry)))
    except OSError:
        pass
test = os.open(path, os.O_DIRECTORY)
try:
    fcntl.flock(test, fcntl.LOCK_EX | fcntl.LOCK_NB)
except BlockingIOError:
    pass
else:
    sys.exit(57)
"""
        self.f.worker.write_text(script.replace(marker, check+marker))
        self.f.digest = hashlib.sha256(self.f.worker.read_bytes()).hexdigest()
        self.args[1] = self.f.digest
        result = self.call(*self.args)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.grant.read_text(), self.f.digest+"\n")
        self.assertFalse((self.f.app/"worker-started").exists())

    def test_authorized_store_must_still_be_present_before_first_grant(self):
        self.check_authorized_store(finish=False)

    def test_authorized_store_must_keep_checked_index_through_finish(self):
        self.check_authorized_store(finish=True)

    def test_finish_rejects_replaced_grant_and_busy_state(self):
        f = self.f
        lock = f.app/"state.json.lock"
        lock.touch(mode=0o600)
        self.assertEqual(self.call(*self.args).returncode, 0)
        original = self.grant.stat()
        finish = [*self.args[:-1], "finish-manual-start", "--grant-id", f"{original.st_dev}:{original.st_ino}"]
        with lock.open("rb") as file:
            fcntl.flock(file.fileno(), fcntl.LOCK_EX)
            self.assertEqual(self.call(*finish).returncode, 1)
        self.assertEqual(self.call(*finish).returncode, 0)
        other = f.app/"replacement"
        other.write_bytes(self.grant.read_bytes())
        other.chmod(0o600)
        replacement = other.stat()
        other.replace(self.grant)
        self.assertEqual(self.call(*finish).returncode, 1)
        self.assertTrue(os.path.samestat(replacement, self.grant.stat()))
        self.assertFalse((f.app/"worker-started").exists())

    def test_revoke_is_repeatable_without_start_or_private_preflight_and_allows_regrant(self):
        f = self.f
        revoke = [*self.args[:-1], "revoke-manual-start"]
        self.assertEqual(self.call(*self.args).returncode, 0)
        # Lost TLS inputs must prevent starting but not prevent withdrawing a grant.
        (f.app/"management-ca.pem").unlink()
        saved = {p: p.read_bytes() for p in f.app.iterdir() if p != self.grant}
        for _ in range(2):
            proc = self.call(*revoke)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn(b"not authorized", proc.stdout)
            self.assertFalse(os.path.lexists(self.grant))
            self.assertEqual({p: p.read_bytes() for p in f.app.iterdir()}, saved)
        (f.app/"management-ca.pem").write_text("fixture")
        (f.app/"management-ca.pem").chmod(0o600)
        self.assertNotEqual(f.invoke("start"), 0)
        self.assertFalse((f.app/"worker-started").exists())
        self.assertEqual(self.call(*self.args).returncode, 0)
        self.assertEqual(self.grant.read_text(), f.digest+"\n")
        self.assertEqual(f.invoke("preuninst"), 0)
        self.assertEqual(f.invoke("postuninst"), 0)
        self.assertFalse(self.grant.exists())

    def test_revoke_requires_the_current_package_and_a_matching_private_grant(self):
        f = self.f
        revoke = [*self.args[:-1], "revoke-manual-start"]
        self.assertEqual(self.call(*self.args).returncode, 0)
        def refused(*args, **env):
            before = self.grant.lstat()
            self.assertEqual(self.call(*(args or revoke), **env).returncode, 1)
            self.assertTrue(os.path.samestat(before, self.grant.lstat()))
        refused(SYNOPKG_PKG_STATUS="UPGRADE")
        refused(SYNOPKG_PKGNAME="Other")
        old = f.worker.read_bytes()
        f.worker.write_bytes(old+b"# updated\n")
        refused()
        f.worker.write_bytes(old)
        self.grant.chmod(0o644)
        refused()
        self.grant.chmod(0o600)
        for data in ("0"*64+"\n", "not an authorization"):
            self.grant.write_text(data)
            refused()
            self.assertEqual(self.grant.read_text(), data)
        self.grant.write_text(f.digest+"\n")
        alias = f.base/"user-file"
        os.link(self.grant, alias)
        refused()
        self.grant.unlink()
        self.grant.symlink_to(alias)
        refused()
        self.assertEqual(alias.read_text(), f.digest+"\n")

    def test_revoke_refuses_a_live_lease_and_does_not_queue_stop(self):
        f = self.f
        revoke = [*self.args[:-1], "revoke-manual-start"]
        self.assertEqual(self.call(*self.args).returncode, 0)
        for folder in (f.var, f.app):
            lock = os.open(folder, os.O_DIRECTORY)
            try:
                fcntl.flock(lock, fcntl.LOCK_EX)
                if folder == f.app:
                    (f.app/"active").mkdir()
                self.assertEqual(self.call(*revoke).returncode, 1)
                self.assertEqual(self.grant.read_text(), f.digest+"\n")
            finally:
                os.close(lock)
        self.assertEqual(list((f.app/"active").iterdir()), [])
        self.assertEqual(self.call(*revoke).returncode, 1)
        self.assertTrue(self.grant.exists())

    def test_revoke_rejects_same_name_replacement_after_read_and_holds_lease(self):
        f = self.f
        self.assertEqual(self.call(*self.args).returncode, 0)
        replacement = f.app/"replacement"
        replacement.write_bytes(self.grant.read_bytes())
        replacement.chmod(0o600)
        expected = replacement.stat()
        checks = []
        def changed():
            lease = os.open(f.app, os.O_DIRECTORY)
            try:
                with self.assertRaises(BlockingIOError):
                    fcntl.flock(lease, fcntl.LOCK_EX | fcntl.LOCK_NB)
            finally:
                os.close(lease)
            checks.append(True)
            if len(checks) == 2:
                replacement.replace(self.grant)
        directory = os.open(f.app, os.O_DIRECTORY)
        try:
            with self.assertRaises(ValueError):
                runpy.run_path(str(COMMAND))["withdraw"](f.app, directory, f.digest, changed)
        finally:
            os.close(directory)
        self.assertEqual(len(checks), 2)
        self.assertTrue(os.path.samestat(expected, self.grant.stat()))
