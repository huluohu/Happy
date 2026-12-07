"""Validate both supported service models with the actual Compose parser."""
import json
import os
from pathlib import Path
import subprocess
import unittest

ROOT = Path(__file__).resolve().parents[1]
CANDIDATE = ROOT / "docker-compose.yml"
PROJECT = "happy-layout-test"


def render(storage=None, *, unconfigured=False):
    env = {k: v for k, v in os.environ.items()
           if not k.startswith(("COMPOSE_", "DOCKER_", "HAPPY_"))}
    env["COMPOSE_DISABLE_ENV_FILE"] = "1"
    if storage is not None or unconfigured:
        env["HAPPY_COMPOSE_MODE"] = "happy-storage-template"
    if storage is not None:
        env["HAPPY_STORAGE_DIR"] = storage
    executable = os.getenv("HAPPY_COMPOSE_PARSER")
    launcher = [executable] if executable else ["docker", "compose"]
    return json.loads(subprocess.check_output(
        launcher + ["-p", PROJECT, "-f", str(CANDIDATE), "config", "--format", "json"],
        cwd=ROOT, env=env, text=True, timeout=20))


class Layout(unittest.TestCase):
    def service(self, model):
        self.assertEqual(set(model["services"]), {"happy"})
        self.assertEqual(set(model["volumes"]), {"happy_data"})
        self.assertEqual(model["volumes"]["happy_data"]["name"], PROJECT + "_happy_data")
        svc = model["services"]["happy"]
        self.assertIs(svc["read_only"], True)
        self.assertEqual(svc["user"], "10001:10001")
        self.assertEqual(len(svc["ports"]), 1)
        self.assertEqual(svc["ports"][0]["host_ip"], "127.0.0.1")
        self.assertEqual(svc["tmpfs"], ["/tmp:rw,nosuid,nodev,noexec,size=16m,mode=1777"])
        self.assertEqual(svc["volumes"][0]["source"], "happy_data")
        self.assertEqual(svc["volumes"][0]["target"], "/var/lib/happy")
        return svc

    def test_existing_default_no_change_to_active_service_or_state_volume(self):
        live = self.service(render())
        self.assertEqual(len(live["volumes"]), 1)
        self.assertNotIn("-management-origin", live["command"])

    def test_exact_existing_host_directory_and_https_use_same_service(self):
        live = self.service(render("/mnt/owned-happy-files"))
        self.assertEqual(len(live["volumes"]), 2)
        mount = live["volumes"][1]
        self.assertEqual((mount["type"], mount["source"], mount["target"]),
                         ("bind", "/mnt/owned-happy-files", "/var/lib/happy-storage"))
        self.assertFalse(mount["bind"].get("create_host_path", False))
        self.assertIn("https://localhost:16666", live["command"])
        self.assertIn("/var/lib/happy/management-tls.json", live["command"])

    def test_never_selects_an_implicit_file_volume(self):
        live = self.service(render(unconfigured=True))
        self.assertEqual(live["volumes"][1]["source"], "/dev/null")
        self.assertEqual(live["volumes"][1]["type"], "bind")


if __name__ == "__main__":
    unittest.main()
