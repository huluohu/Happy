"""Observe the installed setup CLI with controlled readiness replies, no service."""
import contextlib
import io
import json
import fcntl
import os
from pathlib import Path
import runpy
import subprocess
import unittest
from unittest.mock import patch

fixture = runpy.run_path(str(Path(__file__).with_name("test_stage_project.py")))


class CheckReady(unittest.TestCase):
    def test_registered_mount_must_stay_writable_and_same_across_observation(self):
        installed = runpy.run_path(str(Path(__file__).with_name("test_verify_launch.py")))["VerifyLaunch"]
        case = installed()
        self.addCleanup(case.doCleanups)
        with case.installed() as (setup, _, args, app, cfg, files):
            ctx = setup.__globals__
            p, cli = ctx["p"], ctx["cli"]
            state = app / "happy-lifecycle"
            data = app / "state"
            data.mkdir(mode=0o700)
            ca = data / "management-ca.pem"
            ca.write_bytes(b"fixture public CA")
            ca.chmod(0o600)
            # Only model registration and the mount-specific OS observations.
            # Real directories, private approvals and callback CLI remain in use.
            original = ctx["retained_mounts"]
            statvfs = os.fstatvfs
            changed = None

            def role(fd):
                return "files" if os.path.samestat(os.fstat(fd), files.stat()) else "app"

            def mount(fd):
                return b"99" if changed == role(fd) else (b"21" if role(fd) == "app" else b"22")

            def flags(fd):
                if changed == role(fd) + "-ro":
                    return type("ReadOnly", (), {"f_flag": os.ST_RDONLY})
                return statvfs(fd)

            def observe(*values):
                with patch.object(p, "fd_mount_id", mount), patch("os.fstatvfs", flags):
                    return original(*values)

            scope = ctx["lifecycle"]["check_library_mounts"].__globals__

            def roster(path, *args, **opts):
                if path != "/proc/self/mountinfo":
                    return open(path, *args, **opts)
                return io.BytesIO(os.fsencode(
                    f"21 1 8:1 / / rw - ext4 sda rw\n22 21 8:2 / {files} rw - ext4 sdb rw\n"))

            with patch.dict(ctx, confirm=lambda _: True, retained_mounts=observe), \
                    patch.dict(ctx["lifecycle"], media_registration=lambda *_: "a" * 64), \
                    patch.dict(scope, open=roster):
                setup("approve", *args)
                (state / "worker.stopped").unlink()
                (state / "worker.sock").touch(mode=0o600)
                marker = state / "launch.pending"
                marker.write_bytes(b"happy-fnos-owned-worker-v1\n")
                marker.chmod(0o600)
                before = {f.name: f.read_bytes() for f in cfg.iterdir()}

                def answer(*_):
                    nonlocal changed
                    changed = drift
                    return 0

                for action in ("check-ready", "check-owner-status"):
                    cmd = [action, "--files", args[0], "--lock", args[1], "--lock-sha256", args[2]]
                    reply = subprocess.CompletedProcess([], 0, b"owner_enrolled_login_not_checked\n")
                    for drift in (None, "app", "files", "app-ro", "files-ro"):
                        changed = None
                        output = io.StringIO()
                        with self.subTest(action=action, drift=drift), contextlib.redirect_stdout(output), \
                                contextlib.redirect_stderr(io.StringIO()), patch("subprocess.run", return_value=reply), \
                                patch.object(ctx["worker"], "lifetime_request", side_effect=answer) as ipc:
                            if drift:
                                with self.assertRaises(SystemExit) as refusal:
                                    cli(cmd)
                                self.assertEqual(refusal.exception.code, 1)
                                self.assertEqual(output.getvalue(), "")
                            else:
                                cli(cmd)
                                result = json.loads(output.getvalue())
                                if action == "check-ready":
                                    self.assertIs(result["workerReportedReady"], True)
                                else:
                                    self.assertEqual(result, {"ownerStatus": "owner_enrolled_login_not_checked"})
                            self.assertEqual(ipc.call_count, 1 if action == "check-ready" else 2)
                            self.assertEqual(before, {f.name: f.read_bytes() for f in cfg.iterdir()})

    def test_ready_is_explicit_and_retired_on_change(self):
        project = fixture["Project"]()
        project.setUp()
        self.addCleanup(project.doCleanups)
        project.stage(*project.args)
        target = project.out / "Happy/app"
        lock = project.out / "Happy.lock.json"
        app, cfg, files = (project.root / role for role in ("app", "config", "files"))
        for directory in (app, cfg, files):
            directory.mkdir(mode=0o700)
        env = {"TRIM_APPNAME": "Happy", "TRIM_PKGVAR": str(app), "TRIM_PKGETC": str(cfg),
               "TRIM_APPDEST": str(target), "TRIM_DATA_ACCESSIBLE_PATHS": str(files)}
        for prefix in ("TRIM_", "TRIM_RUN_"):
            env.update({prefix + "UID": str(os.getuid()), prefix + "GID": str(os.getgid()),
                        prefix + "USERNAME": "happy_fnos", prefix + "GROUPNAME": "happy_fnos"})
        main = runpy.run_path(str(target / "libexec/happy-fnos-lifecycle.py"))["main"]
        setup = runpy.run_path(str(target / "libexec/configure-launch.py"))["setup"]
        args = (str(files), str(lock), fixture["sha"](lock.read_bytes()))
        with patch.dict(os.environ, env, clear=True), patch("pwd.getpwuid") as user, \
                patch("grp.getgrgid") as group, patch("subprocess.run") as process, \
                patch.dict(setup.__globals__, confirm=lambda _: True, owner_before_approval=lambda *_: None):
            user.return_value.pw_name = group.return_value.gr_name = "happy_fnos"
            user.return_value.pw_gid = os.getgid()
            self.assertEqual(main("install_callback"), 0)
            setup("approve", *args)
            worker = setup.__globals__["worker"]
            cli = setup.__globals__["cli"]
            state = app / "happy-lifecycle"
            marker = state / "launch.pending"
            command = ["check-ready", "--files", args[0], "--lock", args[1], "--lock-sha256", args[2]]

            def refused():
                output = io.StringIO()
                with contextlib.redirect_stdout(output), contextlib.redirect_stderr(io.StringIO()), \
                        self.assertRaises(SystemExit) as result:
                    cli(command)
                self.assertEqual(result.exception.code, 1)
                self.assertEqual(output.getvalue(), "")

            with patch.object(worker, "lifetime_request") as ipc:
                refused()
                ipc.assert_not_called()
                self.assertEqual(main("status"), 3)
                (state / "worker.stopped").unlink()
                # Stand-ins only: the request below is injected at the
                # lifetime_request boundary, not a live socket or supervisor.
                (state / "worker.sock").touch(mode=0o600)
                marker.write_bytes(b"invalid")
                marker.chmod(0o600)
                refused()
                ipc.assert_not_called()
                marker.write_bytes(b"happy-fnos-owned-worker-v1\n")
                self.assertTrue(setup("verify", *args)["enabled"])
                ipc.assert_not_called()

                def answer(directory, verb):
                    self.assertTrue(os.path.samestat(os.fstat(directory), state.stat()))
                    self.assertEqual(verb, "ready")
                    return 0

                def replace(path):
                    other = path.with_name("replacement")
                    other.write_bytes(path.read_bytes())
                    other.chmod(0o600)
                    other.replace(path)
                    return 0

                peer = os.open(state, os.O_DIRECTORY)
                try:
                    fcntl.flock(peer, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    for reply in (lambda *_: 1, lambda *_: 3, TimeoutError(),
                                  lambda *_: replace(marker), lambda *_: replace(cfg / "launch-approval.json")):
                        ipc.reset_mock()
                        ipc.side_effect = reply
                        refused()
                        ipc.assert_called_once()
                        self.assertEqual(ipc.call_args.args[1], "ready")
                    ipc.reset_mock()
                    ipc.side_effect = answer
                    output = io.StringIO()
                    with contextlib.redirect_stdout(output):
                        cli(command)
                    result = json.loads(output.getvalue())
                    self.assertIs(result["workerReportedReady"], True)
                    self.assertIs(result["enabled"], True)
                    ipc.assert_called_once()
                    # This is a separate explicit operation. No health HTTP
                    # probe, no owner credentials, and no retry on uncertainty.
                    process.assert_not_called()
                    command[0] = "check-owner-status"
                    data = app / "state"
                    data.mkdir(mode=0o700)
                    ca = data / "management-ca.pem"
                    ipc.reset_mock()
                    refused()
                    ipc.assert_not_called()
                    ca.write_bytes(b"fixture public CA")
                    ca.chmod(0o600)

                    def probe(argv, **kw):
                        self.assertEqual(argv, [str(target / "bin/happy"), "owner-enrollment-status",
                                               "--listen", "127.0.0.1:16666",
                                               "--management-origin", "https://127.0.0.1:16666",
                                               "--management-ca", str(ca)])
                        self.assertEqual(kw["executable"], "/proc/self/fd/" + str(kw["pass_fds"][0]))
                        self.assertTrue(os.path.samestat(os.stat(kw["executable"]), (target / "bin/happy").stat()))
                        self.assertEqual(kw["env"], {"PATH": "/usr/bin:/bin", "LANG": "C"})
                        self.assertEqual(kw["timeout"], 3)
                        return subprocess.CompletedProcess(argv, 0, b"owner_enrolled_login_not_checked\n")

                    process.side_effect = probe
                    ipc.side_effect = [1]
                    refused()
                    process.assert_not_called()
                    for line in ("owner_enrolled_login_not_checked", "owner_enrollment_required",
                                 "owner_recovery_required"):
                        ipc.reset_mock()
                        ipc.side_effect = [0, 0]
                        process.reset_mock()
                        process.side_effect = lambda argv, **kw: subprocess.CompletedProcess(
                            probe(argv, **kw).args, 0, line.encode() + b"\n")
                        output = io.StringIO()
                        with contextlib.redirect_stdout(output):
                            cli(command)
                        self.assertEqual(json.loads(output.getvalue()), {"ownerStatus": line})
                        process.assert_called_once()
                        self.assertEqual([c.args[1] for c in ipc.call_args_list], ["bound", "bound"])
                    for changed in (ca, marker, cfg / "launch-approval.json", state / "worker.sock"):
                        def late(argv, **kw):
                            replace(changed)
                            return probe(argv, **kw)
                        process.reset_mock()
                        process.side_effect = late
                        ipc.side_effect = [0, 0]
                        refused()
                        process.assert_called_once()
                    for failure in (subprocess.TimeoutExpired("test", 3),
                                    subprocess.CompletedProcess([], 1, b"owner_recovery_required\n"),
                                    subprocess.CompletedProcess([], 0, b"owner_recovery_required\nextra")):
                        process.reset_mock()
                        process.side_effect = [failure]
                        ipc.side_effect = [0, 0]
                        refused()
                        process.assert_called_once()
                    process.reset_mock()
                    process.side_effect = probe
                    ipc.side_effect = [0, 1]
                    refused()
                    process.assert_called_once()
                    process.reset_mock()
                    ipc.reset_mock()
                    (cfg / "launch-approval.json").unlink()
                    refused()
                    ipc.assert_not_called()
                    command[0] = "check-ready"
                    refused()
                    ipc.assert_not_called()
                finally:
                    os.close(peer)
            process.assert_not_called()


if __name__ == "__main__":
    unittest.main()
