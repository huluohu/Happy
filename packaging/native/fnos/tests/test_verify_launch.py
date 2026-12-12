"""Read-only launch observations against staged helpers, not a package manager."""
import fcntl
import os
from pathlib import Path
import runpy
import unittest
from unittest.mock import patch

fixture = runpy.run_path(str(Path(__file__).with_name("test_stage_project.py")))


class VerifyLaunch(unittest.TestCase):
    def test_concurrent_revocation_retires_inflight_verification(self):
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
            before = {path.name: path.read_bytes() for path in cfg.iterdir()}
            # A read-only verification must not compete with the supervisor's
            # exclusive lease. This is not a live worker or a health check.
            lease = os.open(app / "happy-lifecycle", os.O_RDONLY | os.O_DIRECTORY)
            try:
                fcntl.flock(lease, fcntl.LOCK_EX | fcntl.LOCK_NB)
                self.assertEqual(setup("verify", *args), receipt)
            finally:
                os.close(lease)
            preflight = setup.__globals__["p"]
            read_pair = preflight.run
            revoked = {}

            for name in before:
                def replace_record(*params):
                    checked = read_pair(*params)
                    other = cfg / "replacement"
                    other.write_bytes(before[name])
                    other.chmod(0o600)
                    other.replace(cfg / name)
                    return checked

                with self.subTest(name=name), patch.object(preflight, "run", replace_record):
                    with self.assertRaises((OSError, ValueError)):
                        setup("verify", *args)
                self.assertEqual(setup("verify", *args), receipt)

            # A helper can be replaced after both the detached lock and the
            # installed records have passed their individual checks.
            helper = target / "libexec/owned-worker.py"
            original = helper.read_bytes()
            for data in (original, original + b"# other release\n"):
                def replace_helper(*params):
                    checked = read_pair(*params)
                    other = helper.with_name("incoming")
                    other.write_bytes(data)
                    other.chmod(0o644)
                    other.replace(helper)
                    return checked

                with self.subTest(same_bytes=data == original), patch.object(preflight, "run", replace_helper):
                    with self.assertRaises((OSError, ValueError)):
                        setup("verify", *args)
                self.assertEqual({path.name: path.read_bytes() for path in cfg.iterdir()}, before)
                if data != original:
                    with self.assertRaisesRegex(ValueError, "launch helpers"):
                        setup("verify", *args)
                    helper.write_bytes(original)
                self.assertEqual(setup("verify", *args), receipt)

            def replace_payload(*params):
                checked = read_pair(*params)
                payload = target / "bin/happy"
                incoming = payload.with_name("incoming")
                incoming.write_bytes(payload.read_bytes())
                incoming.chmod(0o755)
                incoming.replace(payload)
                return checked

            with patch.object(preflight, "run", replace_payload):
                with self.assertRaises((OSError, ValueError)):
                    setup("verify", *args)
            self.assertEqual(setup("verify", *args), receipt)

            def retire(*params):
                checked = read_pair(*params)
                # Both original readers succeeded; retire this exact pair
                # before verify can return an enabled receipt.
                with patch.object(preflight, "run", read_pair):
                    revoked.update(setup("revoke", *args))
                return checked

            with patch.object(preflight, "run", retire):
                with self.assertRaises((OSError, ValueError)):
                    setup("verify", *args)
            self.assertFalse(revoked["enabled"])
            archive = cfg / revoked["archive"]
            self.assertEqual(list(cfg.iterdir()), [archive])
            self.assertEqual({p.name: p.read_bytes() for p in archive.iterdir()}, before)
            self.assertEqual(main("status"), 3)
            self.assertEqual(list(files.iterdir()), [])
            process.assert_not_called()
