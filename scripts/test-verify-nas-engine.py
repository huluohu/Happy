"""Only tests conservative deployment admission, without making test connections."""
import importlib.util
import io
from pathlib import Path
import unittest
from unittest.mock import patch
import subprocess

HELPER = Path(__file__).resolve().parent.parent / "docker/verify-nas-engine.py"
spec = importlib.util.spec_from_file_location("nas_engine", HELPER)
engine = importlib.util.module_from_spec(spec)
spec.loader.exec_module(engine)


class NASEngineAdmission(unittest.TestCase):
    def test_legacy_versions_never_authorize_shared_lan(self):
        for version in ("26.1.5", "27.5.1", "9.90.0", "0.99.99"):
            with self.subTest(version=version), self.assertRaisesRegex(ValueError, "28.0.0"):
                engine.require_minimum(version)

    def test_stable_version_only_clears_the_minimum_not_network_acceptance(self):
        for version in ("28.0.0", "28.5.2", "29.2.1"):
            with self.subTest(version=version):
                with patch.object(engine, "read_version", return_value=version):
                    record = engine.check()
                    self.assertEqual(record, {"version": version, "status": "version-floor-only",
                                              "network_isolation_verified": False})

    def test_ambiguous_vendor_or_prerelease_versions_fail_closed(self):
        for version in ("28.0.0-rc.1", "28.0.0-vendor", "28.0", "v28.0.0",
                        "28.0.0\n29.0.0", "29.0.00", " 28.0.0",
                        "99." + "9"*200 + ".0", "28.\u0661.0", "latest"):
            with self.subTest(version=version), self.assertRaisesRegex(ValueError, "stable version"):
                engine.require_minimum(version)

    def test_queries_only_server_on_a_fixed_local_unix_socket(self):
        with patch.object(engine.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, stdout=b"28.5.2\n")) as mocked:
            self.assertEqual(engine.read_version(), "28.5.2")
            call = mocked.call_args
            self.assertEqual(call.args[0], ["docker", "--host", "unix:///var/run/docker.sock",
                                            "version", "--format", "{{.Server.Version}}"])
            self.assertEqual(call.kwargs["timeout"], 8)
            self.assertTrue(call.kwargs["check"])
            self.assertTrue(all(not k.startswith("DOCKER_") for k in call.kwargs["env"]))

    def test_daemon_failure_or_malformed_output_does_not_print_permission(self):
        with patch.object(engine, "read_version", side_effect=subprocess.TimeoutExpired("docker", 8)):
            out, err = io.StringIO(), io.StringIO()
            with patch("sys.stdout", out), patch("sys.stderr", err), self.assertRaises(SystemExit) as exc:
                engine.main([])
            self.assertEqual(exc.exception.code, 1)
            self.assertEqual(out.getvalue(), "")
            self.assertIn("local Docker", err.getvalue())
        for bad in (b"28.5.2\n28.5.2\n", b"\x00", b"\xff"):
            with self.subTest(bad=bad), patch.object(engine.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, stdout=bad)):
                with self.assertRaises((UnicodeError, ValueError)):
                    engine.read_version()


if __name__ == "__main__":
    unittest.main()
