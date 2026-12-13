"""Owned rendered-model projections only. No Docker, network, or secret inputs."""
import json
from pathlib import Path
import subprocess
import sys
import unittest


ROOT = Path(__file__).resolve().parents[1]
CLI = ROOT / "docker" / "check-baidu-network.py"
MODES = ("local-relay", "manual-upload", "sync")
PRIVATE = "172.30.92.0/24"
OTHER = "172.30.93.0/24"
SENTINEL = "not-a-real-credential"


def model(mode="local-relay", storage=False, requested=OTHER):
    # Use the shipped command lists verbatim apart from Compose substitutions.
    source = (ROOT / ("docker-compose.baidu-" + mode + ".yml")).read_text(encoding="utf-8")
    command = source.split("    command:\n", 1)[1].split("    volumes:\n", 1)[0]
    args = []
    for line in command.splitlines():
        assert line.startswith("      - ")
        token = line[8:].replace("${HAPPY_PORT:-16666}", "16666")
        if token.startswith("${HAPPY_REGIONAL_MANAGEMENT_CIDR:"):
            token = requested
        if token.startswith("${HAPPY_BAIDU_DATA_FINGERPRINT:"):
            token = "a" * 64
        assert "${" not in token
        args.append(token)
    name = "happy_storage_management" if storage else "default"
    return {
        "services": {"happy": {"networks": {name: None}, "command": args,
                               "environment": {"fixture": SENTINEL}}},
        "networks": {
            "default": {"ipam": {"config": [{"subnet": requested}]}},
            "happy_storage_management": {"ipam": {"config": [{"subnet": PRIVATE}]}},
        },
    }


class RenderedNetworkTests(unittest.TestCase):
    def check(self, value, code, *args):
        raw = value if isinstance(value, bytes) else json.dumps(value).encode()
        p = subprocess.run([sys.executable, "-IB", str(CLI), *args], input=raw,
                           capture_output=True, timeout=5, check=False)
        self.assertEqual(p.returncode, code)
        self.assertEqual(p.stderr, b"")
        self.assertEqual(p.stdout, {0: b"baidu_management_subnet_matches\n",
                                   1: b"baidu_management_subnet_mismatch\n",
                                   2: b"baidu_management_config_invalid\n"}[code])

    def test_each_overlay(self):
        for mode in MODES:
            with self.subTest(mode=mode):
                self.check(model(mode), 0)
                self.check(model(mode, True, PRIVATE), 0)
                self.check(model(mode, True), 1)  # unused default matches; actual storage does not

    def test_custom_storage_subnet(self):
        doc = model("sync", True)
        doc["networks"].pop("default")
        doc["networks"]["happy_storage_management"]["ipam"]["config"][0]["subnet"] = OTHER
        doc["services"]["happy"]["networks"]["happy_storage_management"] = {}
        self.check(doc, 0)

    def test_ambiguous_network_or_command(self):
        for action in (
            lambda s: s.update(networks={}),
            lambda s: s.update(networks={"unknown": None}),
            lambda s: s.update(network_mode="host"),
            lambda s: s["networks"].update(happy_storage_management=None),
            lambda s: s.update(command="happy -container-management-network " + OTHER),
            lambda s: s["command"].extend(["-container-management-network", OTHER]),
            lambda s: s["command"].extend(["--container-management-network=" + OTHER]),
            lambda s: s["command"].insert(0, "--"),
            lambda s: s["command"].pop(),
        ):
            doc = model()
            action(doc["services"]["happy"])
            self.check(doc, 2)

    def test_network_shapes(self):
        for config in ([], [None], [dict(subnet=OTHER)] * 2, [{"subnet": "wrong"}]):
            doc = model()
            doc["networks"]["default"]["ipam"]["config"] = config
            self.check(doc, 2)
        for cidr in ("0.0.0.0/0", "8.8.8.0/24", "172.30.93.1/24", "172.30.93.0/024", "::1/128"):
            self.check(model(requested=cidr), 2)

    def test_no_echo_or_file_arguments(self):
        for raw in (b"", b"\xff", b"null", b"[" * 2000, b" " * 1048577,
                    b'{"services":null,' + json.dumps(model()).encode()[1:]):
            self.check(raw, 2)
        self.check(model(), 2, SENTINEL)


if __name__ == "__main__":
    unittest.main()
