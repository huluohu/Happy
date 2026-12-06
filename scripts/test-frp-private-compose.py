#!/usr/bin/env python3
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("private_compose", Path(__file__).with_name("frp-private-compose.py"))
frp = importlib.util.module_from_spec(spec)
spec.loader.exec_module(frp)


class PrivateCompose(unittest.TestCase):
    def args(self, role, action="render", relay="10.20.30.4"):
        opts = [action, "--role", role, "--relay-ip", relay, "--binary", "/trusted/frp",
                "--credentials", "/secret/enrolled", "--image", "sha256:" + "1" * 64, "--sha256", "2" * 64]
        if role == "relay":
            opts += ["--interface", "lan0", "--connector-ip", "10.20.30.5", "--visitor-ip", "10.20.30.6"]
        return opts

    def test_only_relay_publishes_private_control(self):
        for role in ("relay", "connector", "visitor"):
            a = frp.args(self.args(role))
            doc = frp.compose(a)
            peer = doc["services"]["peer"]
            self.assertEqual(peer["user"], "10001:10001")
            self.assertEqual(peer["cap_drop"], ["ALL"])
            self.assertEqual(peer["restart"], "no")
            self.assertTrue(peer["read_only"])
            self.assertNotIn("network_mode", peer)
            self.assertTrue(all(x["read_only"] and not x["bind"]["create_host_path"] for x in peer["volumes"]))
            if role == "relay":
                self.assertEqual(peer["ports"], [{"target": 17441, "published": "17441", "host_ip": "10.20.30.4", "protocol": "tcp"}])
                self.assertIn("--control-ip=172.29.89.11", peer["command"])
            else:
                self.assertNotIn("ports", peer)
                self.assertIn("--control-ip=10.20.30.4", peer["command"])

    def test_public_wildcard_and_bridge_values_fail(self):
        for val in ("0.0.0.0", "8.8.8.8", "127.0.0.1", "::", "172.29.89.11", "10.020.30.4"):
            with self.subTest(val=val), self.assertRaises(ValueError):
                frp.args(self.args("relay", relay=val))

    def test_source_pins_and_interface_not_optional(self):
        opts = self.args("relay")
        with self.assertRaises(ValueError):
            frp.args(opts[:-2])
        with self.assertRaises(ValueError):
            frp.args(opts[:-1] + ["10.20.30.5"])
        with self.assertRaises(ValueError):
            frp.args(opts[:-5] + ["lo"] + opts[-4:])
        with self.assertRaises(ValueError):
            frp.args(self.args("visitor", action="firewall"))

    def test_source_guard_checks_exact_order_and_original_destination(self):
        a = frp.args(self.args("relay"))
        j, g = frp.firewall(a)
        self.assertEqual(g[0], ["-s", "10.20.30.5", "-i", "lan0", "-m", "conntrack", "--ctorigdst",
                                "10.20.30.4", "--ctorigdstport", "17441", "-j", "RETURN"])
        self.assertEqual(g[-1], ["-j", "DROP"])
        result = '[{"ifname":"lan0","flags":["UP"],"addr_info":[{"local":"10.20.30.4","family":"inet"}]}]'
        with patch.object(frp, "shell", return_value=result), patch.object(
            frp, "output_rules", side_effect=[[["-j", "DOCKER-USER"]], [j], g]
        ):
            frp.verify_firewall(a)
        with patch.object(frp, "shell", return_value=result), patch.object(
            frp, "output_rules", side_effect=[[["-j", "ACCEPT"], ["-j", "DOCKER-USER"]]]
        ), self.assertRaises(ValueError):
            frp.verify_firewall(a)

    def test_failed_relay_check_does_not_start_compose(self):
        with patch.object(frp, "shell", return_value="28.5.2") as shell, patch.object(
            frp, "verify_firewall", side_effect=ValueError("missing firewall")
        ), self.assertRaises(ValueError):
            frp.main(self.args("relay", action="up"))
        self.assertEqual(shell.call_count, 1)
        self.assertEqual(shell.call_args.args[0][:3], ("/usr/bin/docker", "--host", "unix:///var/run/docker.sock"))


if __name__ == "__main__":
    unittest.main()
