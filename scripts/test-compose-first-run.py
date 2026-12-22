"""Render the default first-run Compose file with the actual Compose parser."""
import json
import os
from pathlib import Path
import subprocess
import unittest

ROOT = Path(__file__).resolve().parents[1]
DEFAULT = ROOT / "compose.yaml"
REVIEWED = ROOT / "docker-compose.yml"
PROJECT = "happy-first-run-test"
STORAGE = "/mnt/owned-happy-files"
IMAGE = "docker.io/fooololo/happy:v0.1.4"
# Fields the default file may choose differently: the reviewed-digest file pins
# a digest, a platform and never pulls; the default file follows the Engine.
OWN_CHOICES = {"image", "platform", "pull_policy", "depends_on"}


def render(path=DEFAULT, variables=None, *, unconfigured=False):
    env = {k: v for k, v in os.environ.items()
           if not k.startswith(("COMPOSE_", "DOCKER_", "HAPPY_"))}
    env["COMPOSE_DISABLE_ENV_FILE"] = "1"
    if not unconfigured:
        env["HAPPY_STORAGE_DIR"] = STORAGE
    env.update(variables or {})
    executable = os.getenv("HAPPY_COMPOSE_PARSER")
    launcher = [executable] if executable else ["docker", "compose"]
    return subprocess.run(launcher + ["--project-directory", str(ROOT), "-p", PROJECT, "-f", str(path),
                                     "config", "--format", "json"],
                          cwd=ROOT, env=env, text=True, capture_output=True, timeout=30)


def reviewed_model():
    result = render(REVIEWED, dict(HAPPY_HUB_REPOSITORY="docker.io/fooololo/happy",
                                   HAPPY_HUB_INDEX="a" * 64, HAPPY_HUB_ARCH="arm64"))
    if result.returncode != 0:
        raise AssertionError(result.stderr)
    return json.loads(result.stdout)


class FirstRunCompose(unittest.TestCase):
    def model(self, **variables):
        result = render(variables=variables)
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    def test_one_directory_is_the_only_required_setting(self):
        model = self.model()
        self.assertEqual(set(model), {"name", "services", "volumes", "networks"})
        self.assertEqual(model["name"], PROJECT)
        services = model["services"]
        self.assertEqual(set(services), {"happy-init", "happy"})
        init, live = services["happy-init"], services["happy"]
        for service in (init, live):
            self.assertEqual(service["image"], IMAGE)
            self.assertEqual(service["pull_policy"], "missing")
            self.assertNotIn("platform", service)
            self.assertNotIn("build", service)
            self.assertEqual(service["volumes"], [
                {"type": "volume", "source": "happy_data", "target": "/var/lib/happy", "volume": {}},
                {"type": "bind", "source": STORAGE, "target": "/var/lib/happy-storage",
                 "bind": {"create_host_path": False}}])
        # The one-shot preparation runs as root with exactly the capabilities
        # ownership repair needs, without a network or a writable layer.
        self.assertEqual(init["user"], "0:0")
        self.assertTrue(init["init"])
        self.assertEqual(init["network_mode"], "none")
        self.assertIs(init["read_only"], True)
        self.assertEqual(init["cap_drop"], ["ALL"])
        self.assertEqual(init["cap_add"], ["CHOWN", "FOWNER", "DAC_OVERRIDE"])
        self.assertEqual(init["security_opt"], ["no-new-privileges:true"])
        self.assertEqual(init["restart"], "no")
        self.assertIs(init["healthcheck"]["disable"], True)
        self.assertEqual(init["command"], ["container-init", "-data", "/var/lib/happy", "-storage",
                                           "/var/lib/happy-storage", "-management-origin",
                                           "https://localhost:16666"])
        for absent in ("ports", "networks", "depends_on", "privileged", "environment", "tmpfs"):
            self.assertNotIn(absent, init, absent)

    def test_service_starts_only_after_a_successful_preparation(self):
        live = self.model()["services"]["happy"]
        self.assertEqual(live["depends_on"], {"happy-init": {"condition": "service_completed_successfully",
                                                             "required": True}})
        self.assertEqual(live["user"], "10001:10001")
        self.assertTrue(live["init"])
        self.assertIs(live["read_only"], True)
        self.assertEqual(live["cap_drop"], ["ALL"])
        self.assertNotIn("cap_add", live)
        self.assertEqual(live["security_opt"], ["no-new-privileges:true"])
        self.assertEqual(live["restart"], "unless-stopped")
        self.assertEqual(live["stop_grace_period"], "10s")
        self.assertEqual(live["pids_limit"], 128)
        self.assertEqual(live["mem_limit"], str(512 * 1024 * 1024))
        self.assertEqual(live["tmpfs"], ["/tmp:rw,nosuid,nodev,noexec,size=16m,mode=1777"])
        self.assertEqual(live["ports"], [{"mode": "ingress", "host_ip": "127.0.0.1", "target": 16666,
                                          "published": "16666", "protocol": "tcp"}])
        self.assertEqual(live["networks"], {"happy_storage_management": None})
        self.assertEqual(live["command"], ["-data", "/var/lib/happy", "-listen", "127.0.0.1:16666",
                                           "-container-bind", "0.0.0.0:16666",
                                           "-password-policy", "/var/lib/happy/password-policy.json",
                                           "-container-management-network", "172.30.92.0/24",
                                           "-management-origin", "https://localhost:16666",
                                           "-management-tls-input", "/var/lib/happy/management-tls.json"])
        # The image's own probe does not trust the private CA; the service pins the probe to it.
        self.assertEqual(live["healthcheck"]["test"], ["CMD", "/usr/local/bin/happy", "-healthcheck",
                                                       "-listen", "127.0.0.1:16666",
                                                       "-management-origin", "https://localhost:16666",
                                                       "-management-ca", "/var/lib/happy/management-ca.pem"])
        self.assertEqual(live["healthcheck"]["interval"], "10s")
        self.assertEqual(live["healthcheck"]["timeout"], "3s")
        self.assertEqual(live["healthcheck"]["start_period"], "5s")
        self.assertEqual(live["healthcheck"]["retries"], 3)
        self.assertIsNone(live["healthcheck"].get("disable"))

    def test_storage_directory_is_required_and_never_created(self):
        result = render(unconfigured=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("HAPPY_STORAGE_DIR", result.stderr)

    def test_image_port_and_subnet_follow_the_environment(self):
        services = self.model(HAPPY_IMAGE="registry.example/happy:v9.9.9", HAPPY_PORT="10443",
                              HAPPY_STORAGE_SUBNET="10.42.0.0/24", HAPPY_PULL_POLICY="never")["services"]
        for service in services.values():
            self.assertEqual(service["image"], "registry.example/happy:v9.9.9")
            self.assertEqual(service["pull_policy"], "never")
        self.assertEqual(services["happy-init"]["command"][-1], "https://localhost:10443")
        command = services["happy"]["command"]
        self.assertEqual(command[command.index("-listen") + 1], "127.0.0.1:10443")
        self.assertEqual(command[command.index("-container-bind") + 1], "0.0.0.0:10443")
        self.assertEqual(command[command.index("-container-management-network") + 1], "10.42.0.0/24")
        self.assertEqual(command[command.index("-management-origin") + 1], "https://localhost:10443")
        port = services["happy"]["ports"][0]
        self.assertEqual((port["host_ip"], port["published"], port["target"]), ("127.0.0.1", "10443", 10443))

    def test_running_service_matches_the_reviewed_digest_deployment(self):
        # Both files launch the same hardened service; only the image selection
        # and the preparation step differ.
        live, reviewed = self.model()["services"]["happy"], reviewed_model()["services"]["happy"]
        self.assertEqual({k: v for k, v in live.items() if k not in OWN_CHOICES},
                         {k: v for k, v in reviewed.items() if k not in OWN_CHOICES})
        model, pinned = self.model(), reviewed_model()
        self.assertEqual((model["volumes"], model["networks"]), (pinned["volumes"], pinned["networks"]))

    def test_reviewed_digest_file_keeps_its_single_service_shape(self):
        # The installers under docker/ compare their saved model with this file field by field.
        model = reviewed_model()
        self.assertEqual(set(model["services"]), {"happy"})
        service = model["services"]["happy"]
        self.assertEqual(service["image"], "docker.io/fooololo/happy@sha256:" + "a" * 64)
        self.assertEqual(service["platform"], "linux/arm64")
        self.assertEqual(service["pull_policy"], "never")
        self.assertNotIn("depends_on", service)


if __name__ == "__main__":
    unittest.main()
