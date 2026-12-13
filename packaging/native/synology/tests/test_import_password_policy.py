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

    def interrupt(self):
        script = self.command.with_suffix(".interrupted.py")
        step = "            fresh([name])\n            seen = os.stat(name, dir_fd=directory, follow_symlinks=False)"
        source = self.command.read_text()
        self.assertEqual(source.count(step), 1)
        script.write_text(source.replace(step, "            os._exit(79)\n"+step))
        self.assertEqual(self.call(tool=script).returncode, 79)
        staged, = self.app.iterdir()
        self.assertRegex(staged.name, r"^\.policy-[a-f0-9]{32}$")
        self.assertEqual(staged.read_bytes(), POLICY)
        st = staged.stat()
        return staged, [*self.args[:-1], "finish-staged-policy", "--staged-policy-id", f"{st.st_dev}:{st.st_ino}"]

    def test_finish_staged_policy_only_on_explicit_approved_inode(self):
        staged, args = self.interrupt()
        before = staged.stat()
        self.assertNotEqual(self.call().returncode, 0)
        for bad in (args[:-2], args+args[-2:], self.args+args[-2:], args[:-1]+["1:1"]):
            self.assertNotEqual(self.call(*bad).returncode, 0)
        for index in (1, 5):
            bad = args.copy()
            bad[index] = "0"*64
            self.assertNotEqual(self.call(*bad).returncode, 0)
        self.assertNotEqual(self.call(*args, SYNOPKG_PKG_STATUS="UPGRADE").returncode, 0)
        for directory in (self.app, self.var):
            fd = os.open(directory, os.O_DIRECTORY)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX)
                self.assertNotEqual(self.call(*args).returncode, 0)
            finally:
                os.close(fd)
        self.source.write_bytes(b"changed")
        self.assertNotEqual(self.call(*args).returncode, 0)
        self.source.write_bytes(POLICY)
        self.assertTrue(os.path.samestat(before, staged.stat()))
        self.assertEqual(self.call(*args).returncode, 0)
        self.assertTrue(os.path.samestat(before, self.destination.stat()))
        self.assertEqual(list(self.app.iterdir()), [self.destination])
        self.assertEqual(self.destination.read_bytes(), POLICY)
        self.assertNotEqual(self.call(*args).returncode, 0)

    def test_finish_refuses_change_unrelated_files_and_identical_replacement(self):
        staged, args = self.interrupt()
        for name in ("enable", "active", "state.json", ".policy-"+"z"*32):
            extra = self.app/name
            extra.write_bytes(b"foreign")
            self.assertNotEqual(self.call(*args).returncode, 0)
            self.assertEqual(extra.read_bytes(), b"foreign")
            extra.unlink()
        staged.chmod(0o644)
        self.assertNotEqual(self.call(*args).returncode, 0)
        staged.chmod(0o600)
        staged.write_bytes(b"incomplete")
        self.assertNotEqual(self.call(*args).returncode, 0)
        self.assertEqual(staged.read_bytes(), b"incomplete")
        saved = staged.rename(self.app.parent/"original")
        saved.write_bytes(POLICY)
        staged.symlink_to(saved)
        self.assertNotEqual(self.call(*args).returncode, 0)
        self.assertTrue(staged.is_symlink())
        staged.unlink()
        staged.write_bytes(POLICY)
        staged.chmod(0o600)
        self.assertNotEqual(self.call(*args).returncode, 0)
        self.assertFalse(self.destination.exists())
        self.assertEqual(staged.read_bytes(), POLICY)

    def test_finish_rechecks_policy_and_preserves_late_destination(self):
        self.check(b"""flag=${3%/*}/../interrupt
if [ -e "$flag" ]; then
    if [ "$(cat "$flag")" = reject ]; then echo '{}'; exit 0; fi
    echo other > "${3%/*}/password-policy.json"
fi
echo '{"status":"valid","entryCount":1}'""")
        staged, args = self.interrupt()
        flag = self.app.parent/"interrupt"
        flag.write_text("reject")
        self.assertNotEqual(self.call(*args).returncode, 0)
        self.assertEqual(staged.read_bytes(), POLICY)
        self.assertFalse(self.destination.exists())
        flag.write_text("competing")
        self.assertNotEqual(self.call(*args).returncode, 0)
        self.assertEqual(staged.read_bytes(), POLICY)
        self.assertEqual(self.destination.read_bytes(), b"other\n")

    def interactive(self, status=73):
        self.assertEqual(self.call().returncode, 0)
        # This executable examines only its argv, I/O, and inherited locks.
        # It never prompts, opens an account, or writes to the fixture.
        self.exe.write_text(f"""#!{sys.executable} -IBS
import fcntl, os, sys
app = {str(self.app)!r}
assert sys.argv[1:] == ["-identity-action=initialize-interactive", "-data="+app,
                        "-password-policy="+app+"/password-policy.json"]
assert os.getcwd() == "/" and "SYNOPKG_PKGVAR" not in os.environ
assert os.getpgrp() == os.tcgetpgrp(0) and all(os.isatty(fd) for fd in range(3))
for path in (app, os.path.dirname(app)):
    fd = os.open(path, os.O_DIRECTORY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        pass
    else:
        raise AssertionError("missing package lease")
    finally:
        os.close(fd)
lock = app+"/state.json.lock"
if os.path.exists(lock):
    with open(lock, "rb") as state:
        fcntl.flock(state, fcntl.LOCK_EX | fcntl.LOCK_NB)
sys.exit({status})
""")
        return ["--binary-sha256", digest(self.exe.read_bytes()),
                "--policy-sha256", digest(POLICY), "--confirm", "enroll-first-owner"]

    def terminal(self, argv, *, redirect=False, **env):
        # Only a fresh disposable PTY. No input is written, no terminal
        # output is read, and no user's terminal or Happy binary is used.
        import pty
        import signal
        import time
        pid, master = pty.fork()
        if pid == 0:
            try:
                if redirect:
                    os.dup2(os.open("/dev/null", os.O_WRONLY), 1)
                os.execve(sys.executable, [sys.executable, "-IBS", str(self.command), *argv],
                          dict(self.env, **env))
            finally:
                os._exit(120)
        try:
            end = time.monotonic() + 5
            while time.monotonic() < end:
                seen, status = os.waitpid(pid, os.WNOHANG)
                if seen:
                    return os.waitstatus_to_exitcode(status)
                time.sleep(.01)
            os.kill(pid, signal.SIGKILL)
            os.waitpid(pid, 0)
            self.fail("fixture did not exit")
        finally:
            os.close(master)

    def test_enroll_hands_off_only_fixed_interactive_argv_and_propagates_exit(self):
        argv = self.interactive()
        self.assertEqual(self.terminal(argv), 73)
        self.assertEqual(list(self.app.iterdir()), [self.destination])
        (self.app/"state.json.lock").touch(mode=0o600)
        self.assertEqual(self.terminal(argv), 73)
        self.assertEqual(self.destination.read_bytes(), POLICY)
        self.assertFalse((self.app/"enable").exists())

    def test_enroll_requires_terminal_and_exact_arguments(self):
        argv = self.interactive()
        self.assertEqual(self.call(*argv).returncode, 1)
        self.assertEqual(self.terminal(argv, redirect=True), 1)
        for args in (argv*2, [*argv, "--policy", str(self.source)], [*argv, "--identity-input", "other"]):
            self.assertEqual(self.terminal(args), 2)
        for i in (1, 3):
            self.assertEqual(self.terminal([*argv[:i], "0"*64, *argv[i+1:]]), 1)
        self.assertEqual(self.terminal(argv, SYNOPKG_PKG_STATUS="INSTALL"), 1)
        self.destination.chmod(0o644)
        self.assertEqual(self.terminal(argv), 1)
        self.assertEqual(self.destination.read_bytes(), POLICY)

    def test_enroll_never_adopts_existing_state_or_pending_recovery(self):
        argv = self.interactive()
        for name in ("enable", "active", "state.json", "state.json.identity-pending",
                     "state.json.identity-required", "state.json.lock", "access-token", "other"):
            present = self.app/name
            present.write_bytes(b"preserve")
            present.chmod(0o600)
            self.assertEqual(self.terminal(argv), 1)
            self.assertEqual(present.read_bytes(), b"preserve")
            present.unlink()
        for path in (self.app, self.var):
            fd = os.open(path, os.O_DIRECTORY)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX)
                self.assertEqual(self.terminal(argv), 1)
            finally:
                os.close(fd)
        self.assertEqual(list(self.app.iterdir()), [self.destination])
