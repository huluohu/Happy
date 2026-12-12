"""Controlled interruption of the installed setup CLI; no manager or service."""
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


class FinishRevocation(unittest.TestCase):
    def test_finish_only_the_stable_gap_with_both_original_pins(self):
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
            receipt = setup("approve", *args)
            approval = cfg / "launch-approval.json"
            review = cfg / "launch-review.json"
            original = {x.name: (x.stat().st_ino, x.read_bytes()) for x in (approval, review)}
            grant_pin = fixture["sha"](approval.read_bytes())
            prior = receipt["reviewSHA256"]
            link = os.link

            def interrupt(name, *other, **kwargs):
                if name == review.name:
                    raise InterruptedError
                return link(name, *other, **kwargs)

            with patch("os.link", side_effect=interrupt), self.assertRaises(InterruptedError):
                setup("revoke", *args)
            [archive] = cfg.glob("revoked-*")
            held = archive / approval.name
            self.assertFalse(approval.exists())
            self.assertTrue(held.exists())
            self.assertEqual(main("upgrade_init"), 1)
            self.assertEqual(main("uninstall_init"), 1)
            argv = ["finish-revoke", "--files", args[0], "--lock", args[1], "--lock-sha256", args[2],
                    "--archive", archive.name, "--prior-review-sha256", prior,
                    "--prior-approval-sha256", grant_pin]
            cli = setup.__globals__["cli"]

            def refused(values):
                with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as result:
                    cli(values)
                self.assertEqual(result.exception.code, 1)
                self.assertEqual(original, {x.name: (x.stat().st_ino, x.read_bytes()) for x in (held, review)})
                self.assertFalse(approval.exists())

            for values in (argv[:-2], argv[:-1] + ["0" * 64], argv[:-3] + ["0" * 64] + argv[-2:]):
                refused(values)
            with patch.dict(setup.__globals__, confirm=lambda _: False):
                refused(argv)
            lock_fd = os.open(app / "happy-lifecycle", os.O_DIRECTORY)
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                refused(argv)
            finally:
                os.close(lock_fd)
            duplicate = archive / review.name
            duplicate.write_bytes(review.read_bytes())
            duplicate.chmod(0o600)
            refused(argv)
            duplicate.unlink()
            os.link(review, duplicate)
            refused(argv)
            duplicate.unlink()
            second = cfg / ("revoked-" + ("0" if archive.name[-1] != "0" else "1") * 32)
            second.mkdir(mode=0o700)
            refused(argv)
            second.rmdir()
            move = setup.__globals__["move_review"]

            def competing(*args):
                duplicate.write_bytes(b"unrelated")
                move(*args)

            with patch.dict(setup.__globals__, move_review=competing):
                refused(argv)
            self.assertEqual(duplicate.read_bytes(), b"unrelated")
            duplicate.unlink()
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                cli(argv)
            result = json.loads(output.getvalue())
            self.assertFalse(result["enabled"])
            self.assertEqual(result["archive"], archive.name)
            self.assertEqual(result["reviewSHA256"], prior)
            self.assertEqual(list(cfg.iterdir()), [archive])
            self.assertEqual(original, {x.name: (x.stat().st_ino, x.read_bytes()) for x in archive.iterdir()})
            self.assertEqual(main("upgrade_init"), 0)
            self.assertEqual(main("uninstall_init"), 0)
            self.assertEqual(main("start"), 1)
            self.assertEqual(list(files.iterdir()), [])
            process.assert_not_called()


if __name__ == "__main__":
    unittest.main()
