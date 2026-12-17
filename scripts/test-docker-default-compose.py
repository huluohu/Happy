"""Offline acceptance-harness tests. No Docker access or host changes."""
import copy
from pathlib import Path
import subprocess
import sys
import unittest

from docker_default_compose import default_compose_argv, check_default_config, check_default_runtime

PROJECT = "happy-docker-test-001122334455"
PORT = 16667


class ExactDefaultComposeTest(unittest.TestCase):
    def config(self):
        return {
            "services": {"happy": {
                "build": {"context": "/fixture", "dockerfile": "Dockerfile"},
                "volumes": [{"type": "volume", "source": "happy_data", "target": "/var/lib/happy"}],
                "ports": [{"target": PORT, "published": str(PORT), "host_ip": "127.0.0.1", "protocol": "tcp"}],
            }},
            "volumes": {"happy_data": {"name": PROJECT + "_happy_data"}},
        }

    def runtime(self):
        return {
            "Config": {"Labels": {"com.docker.compose.project": PROJECT, "com.docker.compose.service": "happy"}},
            "HostConfig": {"Tmpfs": {"/tmp": "rw,nosuid,nodev,noexec,size=16m,mode=1777"}},
            "NetworkSettings": {"Ports": {f"{PORT}/tcp": [{"HostIp": "127.0.0.1", "HostPort": str(PORT)}]}},
            "Mounts": [{"Type": "volume", "Name": PROJECT + "_happy_data", "Destination": "/var/lib/happy", "RW": True}],
        }

    def test_exact_default_is_the_only_compose_file(self):
        root = Path("/fixture")
        self.assertEqual(default_compose_argv(root, PROJECT),
                         ["docker", "compose", "--project-directory", "/fixture", "-p", PROJECT, "-f", "/fixture/docker/compose/source.yml"])
        with self.assertRaises(AssertionError):
            default_compose_argv(root, "not-disposable")

    def test_cli_refuses_exact_override_before_inspecting_any_daemon(self):
        result = subprocess.run([
            sys.executable, str(Path(__file__).with_name("check-docker-deployment.py")),
            "--exact-default-compose", "--image", "happy-other:local",
        ], capture_output=True, text=True, timeout=2)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("default evidence does not permit overlays", result.stderr)

    def test_default_rejects_bind_extra_mount_or_foreign_volume(self):
        base = self.config()
        check_default_config(base, PROJECT, PORT)
        for kind, extra in [
            ("extra host bind", {"type": "bind", "source": "/host", "target": "/fixture"}),
            ("extra named volume", {"type": "volume", "source": "other", "target": "/fixture"}),
        ]:
            with self.subTest(kind=kind):
                foreign = copy.deepcopy(base)
                foreign["services"]["happy"]["volumes"].append(extra)
                with self.assertRaises(AssertionError):
                    check_default_config(foreign, PROJECT, PORT)
        foreign = copy.deepcopy(base)
        foreign["volumes"]["happy_data"]["external"] = True
        with self.assertRaises(AssertionError):
            check_default_config(foreign, PROJECT, PORT)

    def test_actual_service_mounts_and_publication_must_match(self):
        base = self.runtime()
        check_default_runtime(base, PROJECT, PORT)
        for changed in ("volume", "bind", "port", "tmpfs", "service"):
            foreign = copy.deepcopy(base)
            if changed == "volume":
                foreign["Mounts"][0]["Name"] = "old-data"
            elif changed == "bind":
                foreign["Mounts"].append({"Type": "bind", "Destination": "/extra"})
            elif changed == "port":
                foreign["NetworkSettings"]["Ports"][f"{PORT}/tcp"][0]["HostIp"] = "0.0.0.0"
            elif changed == "tmpfs":
                foreign["HostConfig"]["Tmpfs"]["/opt"] = "rw"
            else:
                foreign["Config"]["Labels"]["com.docker.compose.service"] = "other"
            with self.subTest(changed=changed), self.assertRaises(AssertionError):
                check_default_runtime(foreign, PROJECT, PORT)


if __name__ == "__main__":
    unittest.main()
