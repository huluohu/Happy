"""Drive the real owned lifecycle entry point with fake Docker, HTTP, and PTY."""
import contextlib
import io
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, patch

from docker_enrolled_recreate import ENROLLED_MARKER

os_close = os.close
ENTRY = Path(__file__).with_name("check-docker-deployment.py")
IMAGE = "sha256:" + "a" * 64
IDS = [ch * 64 for ch in "cdef"]


class FakeWitness:
    def __init__(self, fault, exact_default=False):
        self.fault = fault
        self.exact_default = exact_default
        self.launches = 0
        self.inspected = []
        self.cleaned = False
        self.calls = []
        self.enrolled = False
        self.logged_in = False
        self.rule = {"services": [{"name": "docker-disabled-fixture", "enabled": False}]}

    def docker(self, argv, **kwargs):
        self.calls.append(argv)
        if argv[:3] == ["docker", "image", "inspect"]:
            return self.result([{"Id": "" if self.fault == "empty-image" else IMAGE,
                                 "Os": "linux", "Architecture": "amd64"}])
        if argv[:2] == ["docker", "start"]:
            return self.result(argv[2].encode())
        if argv[:2] == ["docker", "inspect"]:
            self.inspected.append(argv[2])
            return self.result([{
                "Id": argv[2],
                "Image": "sha256:" + "b" * 64 if self.fault == f"image{self.launches}" else IMAGE,
                "Config": {"User": "10001:10001", "Labels": {
                    "com.docker.compose.project": self.project, "com.docker.compose.service": "happy"}},
                "Mounts": [{"Destination": "/var/lib/happy", "Type": "volume", "RW": True,
                            "Name": self.project + "_happy_data", "Source": "/fake/owned", "Driver": "local"}],
                "HostConfig": {"ReadonlyRootfs": True, "Privileged": False, "CapDrop": ["ALL"],
                               "SecurityOpt": ["no-new-privileges"],
                               "Tmpfs": {"/tmp": "rw,nosuid,nodev,noexec,size=16m,mode=1777"}},
                "NetworkSettings": {"Ports": {kwargs["env"]["HAPPY_PORT"] + "/tcp":
                                               [{"HostIp": "127.0.0.1", "HostPort": kwargs["env"]["HAPPY_PORT"]}]}},
                "State": {"Health": {"Status": "healthy"}, "ExitCode": 0, "Running": True},
            }])
        if argv[:2] != ["docker", "compose"]:
            raise AssertionError(argv)
        self.project = argv[5]
        command = argv[8 if self.exact_default else 10]
        if command == "config" and "--format" in argv and self.exact_default:
            port = kwargs["env"]["HAPPY_PORT"]
            return self.result({"services": {"happy": {
                "build": {"context": "/fixture", "dockerfile": "Dockerfile"},
                "volumes": [{"type": "volume", "source": "happy_data", "target": "/var/lib/happy"}],
                "ports": [{"target": int(port), "published": port, "host_ip": "127.0.0.1", "protocol": "tcp"}],
            }}, "volumes": {"happy_data": {"name": self.project + "_happy_data"}}})
        if command == "up":
            self.launches += 1
            self.logged_in = False
        elif command == "ps":
            if self.fault == "empty-recreated" and self.launches == 2:
                return self.result(b"")
            return self.result(IDS[self.launches - 1].encode())
        elif command == "exec":
            return self.result(b"10001:10001:700" if "/usr/bin/stat" in argv else b"x" * 40)
        elif command == "down":
            if self.receipt.exists():
                raise AssertionError("receipt published before the owned cleanup")
            self.cleaned = True
            if self.fault == "cleanup":
                return subprocess.CompletedProcess(argv, 1, b"", b"fake cleanup error")
        elif command not in ("config", "stop", "run"):
            raise AssertionError(argv)
        return self.result(b"")

    @staticmethod
    def result(body):
        return subprocess.CompletedProcess([], 0, body if isinstance(body, bytes) else json.dumps(body).encode(), b"")

    def http(self, request, **kwargs):
        from urllib.error import HTTPError
        path = request.selector
        body = {}
        if path == "/":
            response = MagicMock()
            response.__enter__.return_value = SimpleNamespace(status=200, read=lambda: b'<div id="app">')
            return response
        if path == "/api/auth/mode":
            body = {"kind": "local-account" if self.enrolled else "setup"}
        elif path == "/api/setup":
            if self.enrolled:
                raise HTTPError(request.full_url, 404, "fake setup closed", None, io.BytesIO(b""))
            self.enrolled = True
            self.logged_in = True
        elif path == "/api/login":
            if "token" in json.loads(request.data):
                raise HTTPError(request.full_url, 400, "fake token refused", None, io.BytesIO(b""))
            if not self.enrolled:
                raise HTTPError(request.full_url, 401, "fake unauthorized", None, io.BytesIO(b""))
            self.logged_in = True
        elif path == "/api/state":
            if not self.logged_in:
                raise HTTPError(request.full_url, 401, "fake unauthorized", None, io.BytesIO(b""))
            body = self.rule
        elif path == "/api/preview":
            body = {"id": "fake"}
        elif path == "/api/execute":
            body = {"status": "succeeded"}
            if json.loads(request.data)["key"] == "docker-enrolled-fixture-once":
                self.rule["services"].append(ENROLLED_MARKER)
        elif path != "/health/ready":
            raise AssertionError(path)
        response = MagicMock()
        response.__enter__.return_value = SimpleNamespace(status=200, read=lambda: json.dumps(body).encode())
        return response


class WitnessBoundary(unittest.TestCase):
    def exercise(self, fault, error=None, *, with_receipt=True, exact_default=False):
        fake = FakeWitness(fault, exact_default)
        with tempfile.TemporaryDirectory() as temp:
            receipt = fake.receipt = Path(temp) / "receipt"
            opt = ["--exact-default-compose"] if exact_default else ["--image", "happy-docker-check:amd64"]
            if with_receipt:
                opt += ["--tested-image-id-file", str(receipt)]
            chunks = iter([b'{"plan":{"operation":"identity.local_initialize","id":"fake"}}\nType the exact plan ID\n',
                           b'{"job":{"status":"succeeded"}}\n', b''])

            def pty_read(fd, length):
                self.assertEqual(fd, 9876)
                chunk = next(chunks)
                if not chunk:
                    fake.enrolled = True
                return chunk

            def controlled_pty():
                return 9999, 9876

            def run():
                # Suppress the production PASS strings: this test is not daemon evidence.
                with contextlib.redirect_stdout(io.StringIO()):
                    runpy.run_path(str(ENTRY), run_name="__main__")

            with (patch.object(sys, "argv", [str(ENTRY), *opt]),
                  patch.dict(os.environ, {"DOCKER_HOST": "unix:///owned-mock.sock", "DOCKER_CONTEXT": ""}),
                  patch("docker_enrolled_recreate.check_fixture_log_segment", return_value=None),
                  patch("subprocess.run", side_effect=fake.docker),
                  patch("urllib.request.build_opener", return_value=SimpleNamespace(open=fake.http)),
                  patch("pty.fork", side_effect=controlled_pty),
                  patch("select.select", return_value=([9876], [], [])),
                  patch("os.read", side_effect=pty_read),
                  patch("os.write", return_value=5),
                  patch("os.waitpid", return_value=(9999, 0)),
                  patch("os.close", wraps=os.close) as close):
                real_close = os_close
                close.side_effect = lambda fd: None if fd == 9876 else real_close(fd)
                if error:
                    with self.assertRaisesRegex(*error):
                        run()
                    self.assertFalse(receipt.exists())
                else:
                    run()
                    if with_receipt:
                        self.assertEqual(receipt.read_text(), IMAGE + "\n")
                    else:
                        self.assertFalse(receipt.exists())
            return fake

    def test_default_compose_pins_its_initial_image(self):
        fake = self.exercise(None, with_receipt=False, exact_default=True)
        self.assertTrue(fake.cleaned)
        for cmd in fake.calls:
            if cmd[:2] == ["docker", "compose"]:
                self.assertEqual(cmd[6:8], ["-f", str(ENTRY.parent.parent / "docker/compose/source.yml")])
                self.assertNotEqual(cmd[8], "-f")
        for stage in (2, 3, 4):
            with self.subTest(stage=stage):
                self.exercise(f"image{stage}", (ValueError, "exact tested image"),
                              with_receipt=False, exact_default=True)

    def test_success_publishes_only_after_inspects_and_cleanup(self):
        fake = self.exercise(None)
        self.assertEqual(list(dict.fromkeys(fake.inspected)), IDS)
        self.assertTrue(fake.cleaned)

    def test_ordinary_image_test_needs_no_receipt(self):
        fake = self.exercise(None, with_receipt=False)
        self.assertTrue(fake.cleaned)
        self.assertEqual(list(dict.fromkeys(fake.inspected)), IDS)

    def test_bad_or_empty_image_never_publishes(self):
        for fault, count in (("image1", 1), ("image2", 2), ("empty-image", 0), ("empty-recreated", 1)):
            with self.subTest(fault=fault):
                fake = self.exercise(fault, (ValueError, "exact tested image|candidate identity"))
                self.assertEqual(len(fake.inspected), count)
                self.assertEqual(fake.cleaned, fault != "empty-image")

    def test_owner_enrollment_or_final_recreate_wrong_image_never_publishes(self):
        for fault in ("image3", "image4"):
            with self.subTest(fault=fault):
                fake = self.exercise(fault, (ValueError, "exact tested image|candidate identity"))
                self.assertTrue(fake.cleaned)

    def test_cleanup_failure_never_publishes(self):
        fake = self.exercise("cleanup", (AssertionError, "owned project cleanup failed"))
        self.assertEqual(list(dict.fromkeys(fake.inspected)), IDS)
        self.assertTrue(fake.cleaned)


if __name__ == "__main__":
    unittest.main()
