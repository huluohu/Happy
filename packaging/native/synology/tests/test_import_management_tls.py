"""Synthetic checker contracts only. No listener, CA keys, or actual Happy state."""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parents[1]
COMMAND = HERE/"import-management-tls.py"
CA, TLS = "management-ca.pem", "management-tls.json"
PENDING = ".initial-management-tls.pending"


def sha(b):
    return hashlib.sha256(b).hexdigest()


class InitialTLS(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.var, target, self.source = root/"var", root/"payload", root/"inputs"
        self.app = self.var/"happy"
        self.app.mkdir(mode=0o700, parents=True)
        self.source.mkdir(mode=0o700)
        self.payload = {CA:b"synthetic-anchor", TLS:b"synthetic-bundle"}
        self.state = {"state.json.lock":b"", "state.json.identity-required":b"happy-identity-required-v1\n",
                      "state.json":b"synthetic-state", "password-policy.json":b"synthetic-policy"}
        for folder, files in ((self.source, self.payload), (self.app, self.state)):
            for name, data in files.items():
                (folder/name).write_bytes(data)
                (folder/name).chmod(0o600)
        self.env = dict(SYNOPKG_PKGNAME="Happy", SYNOPKG_PKGVAR=str(self.var), SYNOPKG_PKGDEST=str(target))
        self.exe = target/"bin"/"happy"
        self.exe.parent.mkdir(parents=True)
        self.command = root/COMMAND.name
        code = COMMAND.read_text().replace('pwd.getpwnam("Happy")', 'pwd.getpwuid(os.getuid())')
        code = code.replace('r"/volume[1-9][0-9]*/@appstore/Happy"', repr(str(target)))
        code = code.replace('r"/volume[1-9][0-9]*/@appdata/Happy"', repr(str(self.var)))
        self.command.write_text(code)
        (root/"lifecycle.py").write_bytes((HERE/"lifecycle.py").read_bytes())
        self.checker()

    def checker(self, tls_action=":", **changes):
        summary = dict(format="enrolled", schema=3, services=0, enabledServices=0, unresolvedJobs=0)
        summary.update(changes.pop("counts", {}))
        report = dict(mode="read-only", source=summary, candidate=summary, enrolledFence=True, pendingJournal=False,
                      disposition="enrolled_backup_untrusted", blockers=["independent_authorization_required",
                          "qualified_apply_unavailable", "candidate_identity_not_authority"],
                      grantIssued=False, applyAvailable=False)
        report.update(changes)
        self.exe.write_text(f"""#!/bin/sh
if [ "$#" = 4 ] && [ "$1" = -data ] && [ "$3" = -recovery-inspect ] && [ "$4" = "$2/state.json" ]; then
    echo '{json.dumps(report, separators=(',', ':'))}'
    exit 0
fi
[ "$#" = 3 ] && [ "$1" = management-tls-check ] && [ "$3" = --listen=127.0.0.1:16666 ] || exit 41
dir=${{2#--data=}}
[ "$(cat "$dir/management-ca.pem")" = synthetic-anchor ] || exit 42
[ "$(cat "$dir/management-tls.json")" = synthetic-bundle ] || exit 43
{tls_action}
""")
        self.exe.chmod(0o755)
        self.args = ["--binary-sha256", sha(self.exe.read_bytes()), "--input", str(self.source),
                     "--ca-sha256", sha(self.payload[CA]), "--tls-sha256", sha(self.payload[TLS]),
                     "--confirm", "import-initial-tls"]

    def call(self, *args, tool=None, **env):
        result = subprocess.run([sys.executable, "-IBS", str(tool or self.command), *(args or self.args)],
                                env=dict(self.env, **env), capture_output=True, timeout=6)
        for part in [b"synthetic", b"enrolled_backup", str(self.source).encode(), self.args[7].encode()]:
            self.assertNotIn(part, result.stdout+result.stderr)
        return result.returncode

    def snapshot(self):
        return {p.name:p.read_bytes() for p in self.app.iterdir()}

    def test_install_on_stopped_enrolled_package_only_once(self):
        self.assertNotEqual(self.call(tool=COMMAND), 0)
        self.assertEqual(self.call(), 0)
        self.assertEqual(self.snapshot(), {**self.state, **self.payload})
        for name in self.payload:
            info = (self.app/name).stat()
            self.assertEqual(info.st_mode & 0o777, 0o600)
            self.assertEqual(info.st_nlink, 1)
            self.assertFalse(os.path.samestat(info, (self.source/name).stat()))
        self.assertNotEqual(self.call(), 0)

    def test_profile_inspection_rejects_unknown_or_active_state(self):
        for changes in (dict(mode="other"), dict(pendingJournal=True), dict(enrolledFence=False),
                        dict(counts={"schema":4}), dict(counts={"services":1,"enabledServices":1}),
                        dict(counts={"unresolvedJobs":1}), dict(grantIssued=True), dict(blockers=[]), dict(candidate={"format":"invalid"}),
                        dict(source={"format":"enrolled","enabledServices":1,"unresolvedJobs":1})):
            self.checker(**changes)
            self.assertNotEqual(self.call(), 0)
        self.checker()
        for name in ("enable", "active", "state.json.identity-pending", "access-token"):
            (self.app/name).touch()
            self.assertNotEqual(self.call(), 0)
            (self.app/name).unlink()
        self.assertNotEqual(self.call(SYNOPKG_PKG_STATUS="UPGRADE"), 0)
        self.assertEqual(self.snapshot(), self.state)

    def test_unapproved_material_or_failed_check_does_not_publish(self):
        for i in (1, 5, 7):
            self.assertNotEqual(self.call(*self.args[:i], "0"*64, *self.args[i+1:]), 0)
        for cmd in ("exit 1", "echo synthetic-bundle >&2", "echo synthetic-anchor"):
            self.checker(cmd)
            self.assertNotEqual(self.call(), 0)
        self.checker()
        (self.source/TLS).chmod(0o644)
        self.assertNotEqual(self.call(), 0)
        self.assertEqual(self.snapshot(), self.state)

    def test_explicit_resume_requires_exact_retained_stage(self):
        normal = self.command.read_text()
        self.command.write_text(normal.replace("            publish(TLS_PENDING, TLS)",
                                              "            os._exit(45)"))
        self.assertEqual(self.call(), 45)
        self.command.write_text(normal)
        self.assertEqual(self.snapshot(), {**self.state, CA:self.payload[CA], PENDING:self.payload[TLS]})
        self.assertNotEqual(self.call(), 0)
        self.args[-1] = "complete-initial-tls"
        (self.app/PENDING).write_bytes(b"changed")
        self.assertNotEqual(self.call(), 0)
        (self.app/PENDING).write_bytes(self.payload[TLS])
        self.assertEqual(self.call(), 0)
        self.assertEqual(self.snapshot(), {**self.state, **self.payload})

    def reviewed_install(self, *, lose=False, acknowledge=True):
        normal = self.command.read_text()
        if lose:
            self.command.write_text(normal.replace("            publish(TLS_PENDING, TLS)",
                                                   "            publish(TLS_PENDING, TLS)\n            os._exit(46)"))
        with subprocess.Popen([sys.executable, "-IBS", str(self.command), *self.args, "--emit-pair-review"],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=self.env) as p:
            import select
            try:
                self.assertTrue(select.select([p.stdout], [], [], 6)[0])
                line = p.stdout.readline()
                kind, app, ca, tls, pin = line.decode("ascii").rstrip("\n").split(" ")
                self.assertEqual(kind, "dsm-tls-prepublish-v1")
                self.assertRegex(pin, r"^[0-9a-f]{64}$")
                def identity(path):
                    info = path.lstat()
                    return f"{info.st_dev}:{info.st_ino}"
                self.assertEqual(app, identity(self.app))
                self.assertEqual(ca, identity(self.app/".initial-management-ca.pending"))
                self.assertEqual(tls, identity(self.app/PENDING))
                self.assertFalse((self.app/CA).exists() or (self.app/TLS).exists())
                out, err = p.communicate((pin+"\n").encode() if acknowledge else b"", timeout=6)
            finally:
                if p.poll() is None:
                    p.kill()
                self.command.write_text(normal)
            self.assertEqual(p.returncode, 1 if not acknowledge else (46 if lose else 0))
            if not acknowledge:
                self.assertFalse((self.app/CA).exists() or (self.app/TLS).exists())
                return
            self.assertEqual(ca, identity(self.app/CA))
            self.assertEqual(tls, identity(self.app/TLS))
            self.assertNotIn(b"synthetic", line+out+err)
        return self.args[:-1]+["inspect-installed-tls", "--pair-review-sha256", pin,
                               "--installed-app-id", app, "--installed-ca-id", ca, "--installed-tls-id", tls]

    def test_inspect_after_final_rename_never_replays(self):
        args = self.reviewed_install(lose=True)
        before = self.snapshot()
        self.assertEqual(self.call(*args), 0)
        for i in (-1, -3, -5, -7):
            wrong = args.copy()
            wrong[i] = "9:9" if i != -7 else "0"*64
            self.assertNotEqual(self.call(*wrong), 0)
        for invalid in (args[:-2], args+args[-2:], args+["--staged-tls-id",args[-1]],
                        args+["--emit-pair-review"], self.args+args[-8:]):
            self.assertNotEqual(self.call(*invalid), 0)
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(self.call(*args), 0)

    def test_review_deadline_includes_partial_line_and_full_pipe(self):
        import select
        import time
        # Shorten the private test copy only, never expose a timeout flag.
        source = self.command.read_text()
        self.command.write_text(source.replace("approval, timeout=180):", "approval, timeout=0.3):"))
        for mode in ("partial", "full"):
            with self.subTest(mode=mode):
                rx, tx = os.pipe()
                try:
                    if mode == "full":
                        os.set_blocking(tx, False)
                        with self.assertRaises(BlockingIOError):
                            while True:
                                os.write(tx, b"x"*4096)
                        os.set_blocking(tx, True)
                    before = time.monotonic()
                    with subprocess.Popen([sys.executable, "-IBS", str(self.command), *self.args, "--emit-pair-review"],
                                          stdin=subprocess.PIPE, stdout=tx, stderr=subprocess.PIPE, env=self.env) as p:
                        try:
                            if mode == "partial":
                                self.assertTrue(select.select([rx], [], [], 3)[0])
                                plan = os.read(rx, 512)
                                self.assertTrue(plan.startswith(b"dsm-tls-prepublish-v1 "))
                                p.stdin.write(plan.split()[-1])  # writer stays open, no LF
                                p.stdin.flush()
                            self.assertEqual(p.wait(timeout=4), 1)
                            self.assertIn(b"Review timed out", p.stderr.read())
                        finally:
                            if p.poll() is None:
                                p.kill()
                    self.assertGreaterEqual(time.monotonic()-before, 0.29)
                    self.assertTrue(os.get_blocking(tx))
                    self.assertEqual(self.snapshot(), {**self.state, PENDING:self.payload[TLS],
                                                       ".initial-management-ca.pending":self.payload[CA]})
                    # Only the private fixture is reset between independent trials.
                    for name in (PENDING, ".initial-management-ca.pending"):
                        (self.app/name).unlink()
                finally:
                    os.close(rx)
                    os.close(tx)

    def test_no_publication_before_review_acknowledgment(self):
        self.reviewed_install(acknowledge=False)

    def test_inspect_final_requires_unchanged_identity_and_approval(self):
        args = self.reviewed_install()
        for name in (CA, TLS):
            saved = (self.app/name).rename(self.var/name)
            (self.app/name).write_bytes(saved.read_bytes())
            (self.app/name).chmod(0o600)
            self.assertNotEqual(self.call(*args), 0)
            saved.replace(self.app/name)
        (self.app/"enable").touch(mode=0o600)
        self.assertNotEqual(self.call(*args), 0)
        (self.app/"enable").unlink()
        self.assertEqual(self.call(*args), 0)
        src = self.source/CA
        src.rename(self.var/CA)
        src.write_bytes(self.payload[CA])
        src.chmod(0o600)
        self.assertNotEqual(self.call(*args), 0)

    def test_partial_unrelated_files_never_adopted(self):
        for name in (CA,TLS):
            (self.app/name).write_bytes(self.payload[name])
            (self.app/name).chmod(0o600)
            before = (self.app/name).stat()
            self.assertNotEqual(self.call(), 0)
            self.assertNotEqual(self.call(*self.args[:-1], "complete-initial-tls"), 0)
            self.assertTrue(os.path.samestat(before, (self.app/name).stat()))
            (self.app/name).unlink()

    def test_admission_locks_existing_approval_and_same_name_arrival(self):
        for path in (self.var, self.app, self.app/"state.json.lock"):
            fd = os.open(path, os.O_RDONLY)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX)
                self.assertNotEqual(self.call(), 0)
            finally:
                os.close(fd)
        self.assertEqual(self.snapshot(), self.state)
        self.command.write_text(self.command.read_text().replace(
            "            publish(TLS_PENDING, TLS)",
            "            (app/TLS).write_bytes(b'unrelated')\n            publish(TLS_PENDING, TLS)"))
        self.assertNotEqual(self.call(), 0)
        self.assertEqual(self.snapshot(), {**self.state, CA:self.payload[CA], PENDING:self.payload[TLS], TLS:b"unrelated"})

    def test_recheck_rejects_swapped_source_or_unsafe_input(self):
        self.checker('echo other > "$dir/management-ca.pem"')
        self.assertNotEqual(self.call(), 0)
        self.assertEqual(self.snapshot(), self.state)
        self.checker()
        (self.source/CA).write_bytes(self.payload[CA])
        backup = self.source.parent/"copy"
        (self.source/TLS).rename(backup)
        (self.source/TLS).symlink_to(backup)
        self.assertNotEqual(self.call(), 0)
        self.assertEqual(self.snapshot(), self.state)

    def staged(self, *, both):
        ca_pending = ".initial-management-ca.pending"
        normal = self.command.read_text()
        mark = "                    os.fsync(fd)\n"
        self.assertEqual(normal.count(mark), 1)
        halt = "                    if name == " + ("CA_PENDING" if both else "TLS_PENDING") + ": os._exit(46)\n"
        self.command.write_text(normal.replace(mark, mark + halt))
        self.assertEqual(self.call(), 46)
        self.command.write_text(normal)
        held = {PENDING:self.payload[TLS]}
        if both:
            held[ca_pending] = self.payload[CA]
        self.assertEqual(self.snapshot(), {**self.state, **held})
        self.assertNotEqual(self.call(), 0)
        self.assertNotEqual(self.call(*self.args[:-1], "complete-initial-tls"), 0)
        ids = []
        for name, flag in ((PENDING, "--staged-tls-id"), (ca_pending, "--staged-ca-id")):
            if name in held:
                st = (self.app/name).stat()
                ids.extend([flag, f"{st.st_dev}:{st.st_ino}"])
        return [*self.args[:-1], "finish-staged-tls", *ids]

    def test_finish_after_first_file_sync(self):
        argv = self.staged(both=False)
        first = (self.app/PENDING).stat()
        self.assertNotEqual(self.call(*argv, "--staged-ca-id", "1:2"), 0)
        self.assertNotEqual(self.call(*argv[:-2]), 0)
        self.assertNotEqual(self.call(*argv, *argv[-2:]), 0)
        self.assertEqual(self.call(*argv), 0)
        self.assertTrue(os.path.samestat((self.app/TLS).stat(), first))
        self.assertEqual(self.snapshot(), {**self.state, **self.payload})
        self.assertNotEqual(self.call(*argv), 0)

    def test_finish_after_both_file_syncs(self):
        argv = self.staged(both=True)
        ca = self.app/".initial-management-ca.pending"
        first, second = (self.app/PENDING).stat(), ca.stat()
        self.assertNotEqual(self.call(*argv[:-2]), 0)
        self.assertNotEqual(self.call(*argv[:-1], "1:2"), 0)
        self.assertNotEqual(self.call(*self.args, *argv[-4:]), 0)
        with (self.app/"state.json.lock").open("rb") as locked:
            fcntl.flock(locked.fileno(), fcntl.LOCK_EX)
            self.assertNotEqual(self.call(*argv), 0)
        self.assertEqual(self.call(*argv), 0)
        self.assertTrue(os.path.samestat((self.app/TLS).stat(), first))
        self.assertTrue(os.path.samestat((self.app/CA).stat(), second))
        self.assertEqual(self.snapshot(), {**self.state, **self.payload})

    def test_incomplete_or_substituted_stage_never_published(self):
        argv = self.staged(both=False)
        pending = self.app/PENDING
        for fragment in (b"", b"truncated"):
            pending.write_bytes(fragment)
            before = self.snapshot()
            self.assertNotEqual(self.call(*argv), 0)
            self.assertEqual(self.snapshot(), before)
        pending.write_bytes(self.payload[TLS])
        other = self.var/"same-bytes"
        other.write_bytes(self.payload[TLS])
        other.chmod(0o600)
        other.replace(pending)
        before = self.snapshot()
        self.assertNotEqual(self.call(*argv), 0)
        self.assertEqual(self.snapshot(), before)

    def test_approval_and_staged_identity_rechecked_after_external_checker(self):
        argv = self.staged(both=True)
        original = self.snapshot()
        for index in (1, 5, 7):
            self.assertNotEqual(self.call(*argv[:index], "0"*64, *argv[index+1:]), 0)
            self.assertEqual(self.snapshot(), original)
        source = self.command.read_text()
        mark = '        require(custody(initial) == baseline)\n'
        self.assertEqual(source.count(mark), 1)
        self.command.write_text(source.replace(mark, mark +
            '        (app/"peer").write_bytes((app/CA_PENDING).read_bytes())\n'
            '        (app/"peer").chmod(0o600)\n'
            '        (app/"peer").replace(app/CA_PENDING)\n'))
        self.assertNotEqual(self.call(*argv), 0)
        self.assertEqual(self.snapshot(), original)

    def test_staged_does_not_follow_links_or_cross_into_completion(self):
        argv = self.staged(both=True)
        ca = self.app/".initial-management-ca.pending"
        kept = self.var/"saved"
        ca.rename(kept)
        ca.symlink_to(kept)
        self.assertNotEqual(self.call(*argv), 0)
        self.assertTrue(ca.is_symlink())
        ca.unlink()
        kept.rename(self.app/CA)
        self.assertNotEqual(self.call(*argv), 0)
        self.assertNotEqual(self.call(*argv[:-2]), 0)
        self.assertEqual(self.call(*self.args[:-1], "complete-initial-tls"), 0)
        self.assertEqual(self.snapshot(), {**self.state, **self.payload})

    def test_no_new_ca_if_source_or_checker_has_changed(self):
        argv = self.staged(both=False)
        before = self.snapshot()
        (self.source/CA).write_bytes(b"other")
        self.assertNotEqual(self.call(*argv), 0)
        self.assertEqual(self.snapshot(), before)
        (self.source/CA).write_bytes(self.payload[CA])
        self.checker("exit 66")
        argv[1] = self.args[1]
        self.assertNotEqual(self.call(*argv), 0)
        self.assertEqual(self.snapshot(), before)
