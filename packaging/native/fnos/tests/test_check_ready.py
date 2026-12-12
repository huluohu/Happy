"""Observe the installed setup CLI with controlled readiness replies, no service."""
import contextlib
import io
import json
import fcntl
import os
from pathlib import Path
import runpy
import unittest
from unittest.mock import patch

fixture = runpy.run_path(str(Path(__file__).with_name("test_stage_project.py")))


class CheckReady(unittest.TestCase):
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
                patch.dict(setup.__globals__, confirm=lambda _: True):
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
                    (cfg / "launch-approval.json").unlink()
                    refused()
                    ipc.assert_called_once()
                finally:
                    os.close(peer)
            process.assert_not_called()


if __name__ == "__main__":
    unittest.main()
