#!/usr/bin/env python3
import importlib.util
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
import os
import stat
import tempfile
from pathlib import Path
import unittest
from unittest.mock import patch

s = importlib.util.spec_from_file_location("acme_op", Path(__file__).with_name("acme-frontend-compose.py"))
acme = importlib.util.module_from_spec(s)
s.loader.exec_module(acme)


class ACMEOperator(unittest.TestCase):
    def opts(self, action):
        return [action, "--image", "sha256:"+"a"*64, "--namespace","owned",
                "--root","/srv/acme","--data","/srv/acme/data","--profile","/srv/acme/front.json",
                "--listen","127.0.0.1:16666"]

    def test_payload_never_publishes_or_mounts_socket(self):
        a=acme.args(self.opts("up"))
        p=acme.payload(a,"b"*64)["services"]["happy"]
        self.assertEqual(p["network_mode"],"container:"+"b"*64)
        self.assertEqual(p["user"],"10001:10001")
        self.assertTrue(p["read_only"])
        self.assertNotIn("ports",p)
        self.assertEqual([x["source"] for x in p["volumes"]],["/srv/acme"])
        self.assertFalse(p["volumes"][0].get("read_only", False))

    def test_checked_network_none(self):
        data={"Id":"b"*64,"State":{"Running":True},"HostConfig":{"NetworkMode":"none","Privileged":False},
              "NetworkSettings":{"Networks":{"none":{}},"Ports":{}}}
        with patch.object(acme,"run",return_value=json.dumps([data])):
            self.assertEqual(acme.holder("owned"),"b"*64)
        data["NetworkSettings"]["Networks"]["bridge"]={}
        with patch.object(acme,"run",return_value=json.dumps([data])), self.assertRaises(ValueError):
            acme.holder("owned")

    def test_wrong_project_rejected(self):
        a=acme.args(self.opts("down"))
        r=[{"Config":{"Labels":{"com.docker.compose.service":"happy","io.happy.acme.custody":"x"*64}}}]
        with patch.object(acme,"run",side_effect=["a"*64, json.dumps(r)]),self.assertRaises(ValueError):
            acme.verify_project(a)
        r[0]["Config"]["Labels"]["io.happy.acme.custody"]=acme.custody_id(a.root)
        with patch.object(acme,"run",side_effect=["a"*64,json.dumps(r)]):
            acme.verify_project(a)

    def test_wildcard_listen_denied(self):
        with self.assertRaises(ValueError):
            acme.args(self.opts("up")[:-1]+["0.0.0.0:16666"])

    def test_repeated_outcome_inputs_never_reach_docker_or_custody(self):
        base = ["outcome", "--image", "sha256:" + "a"*64,
                "--root", "/srv/acme", "--policy", "/srv/acme/original.json"]
        for extra in (
            ["--policy=/srv/acme/other.json"],
            ["--policy", "/srv/acme/original.json"],
            ["--root=/srv/other", "--policy", "/srv/other/renew.json"],
            ["--root=/srv/acme"],
            ["--image=sha256:" + "b"*64],
            ["--project", "happy-acme-1", "--project=happy-acme-1"],
        ):
            with self.subTest(option=extra), patch.object(acme, "run") as run, \
                    patch.object(acme, "verify_custody") as custody, \
                    redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
                run.side_effect = ["29.0.0", "", ""]
                with self.assertRaises(SystemExit) as rejected:
                    acme.main(base + extra)
                self.assertEqual(rejected.exception.code, 2)
                self.assertEqual(out.getvalue(), "")
                self.assertNotIn("/srv/", err.getvalue())
                custody.assert_not_called()
                run.assert_not_called()

    def test_full_outcome_does_not_replace_reviewed_frontend_arguments(self):
        full = self.opts("outcome") + ["--policy=/srv/acme/renew.json"]
        for key in ("--namespace", "--data", "--profile", "--listen"):
            with self.subTest(option=key), redirect_stderr(StringIO()):
                with self.assertRaises(SystemExit):
                    acme.args(full + [key + "=" + full[full.index(key) + 1]])
        cold = acme.args(["outcome", "--image=sha256:" + "a"*64,
                          "--root=/srv/acme", "--policy=/srv/acme/renew.json"])
        self.assertEqual(cold.project, "happy-acme-frontend")
        self.assertEqual(acme.payload(cold, None), acme.payload(acme.args(full), "unused"))

    def test_outcome_only_calls_offline_reader(self):
        a=acme.args(self.opts("outcome")+["--policy","/srv/acme/renew.json"])
        p=acme.payload(a,"b"*64)["services"]["happy"]
        self.assertEqual(p["command"],["acme-renewal-outcome","--policy","/srv/acme/renew.json"])


    def test_outcome_runs_without_joining_the_frontend_namespace(self):
        argv = self.opts("outcome")+["--policy","/srv/acme/renew.json"]
        def fake_run(command, doc=None, *, capture=False):
            if command[-1] == "{{.Server.Version}}":
                return "29.0.0"
            self.assertEqual(command[-5:], ("run", "--rm", "--no-deps", "-T", "happy"))
            self.assertFalse(capture)
            payload = json.loads(doc)["services"]["happy"]
            self.assertEqual(payload["network_mode"], "none")
            self.assertEqual(payload["command"], ["acme-renewal-outcome", "--policy", "/srv/acme/renew.json"])
            self.assertEqual(payload["entrypoint"], ["/usr/local/bin/happy"])
            self.assertEqual(payload["user"], "10001:10001")
            self.assertTrue(payload["read_only"])
            self.assertTrue(payload["volumes"][0].get("read_only", False))
            self.assertNotIn("ports", payload)
            return ""
        with patch.object(acme, "verify_custody") as custody, \
                patch.object(acme, "verify_project") as project, \
                patch.object(acme, "holder", side_effect=AssertionError("outcome looked up the frontend namespace")), \
                patch.object(acme, "run", side_effect=fake_run) as run:
            acme.main(argv)
            custody.assert_called_once()
            project.assert_called_once()
            self.assertEqual(run.call_count, 2)

    def test_cold_outcome_does_not_need_frontend_files_or_namespace(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            root.chmod(0o700)
            policy = root / "renew.json"
            policy.touch(mode=0o600)
            marker = root / ".happy-acme-root"
            marker.write_bytes(acme.MARKER)
            marker.chmod(0o600)
            argv = ["outcome", "--image", "sha256:" + "a"*64,
                    "--root", str(root), "--policy", str(policy)]
            calls = []

            def fixture_run(command, doc=None, *, capture=False):
                if command[-1] == "{{.Server.Version}}":
                    return "29.0.0"
                if command[3] == "ps":
                    return ""
                self.assertEqual(command[-5:], ("run", "--rm", "--no-deps", "-T", "happy"))
                calls.append(json.loads(doc)["services"]["happy"])
                return ""

            original = Path.lstat
            owner = 10001

            def ownership(path):
                # Preserve real fixture paths, file types, modes and link counts.
                # The test runner need not have UID:GID 10001:10001.
                values = list(original(path))
                values[stat.ST_UID] = owner
                values[stat.ST_GID] = 10001
                return os.stat_result(values)

            with patch.object(Path, "lstat", ownership), patch.object(acme, "run", side_effect=fixture_run):
                acme.main(argv)
                self.assertEqual(len(calls), 1)
                service = calls.pop()
                full = acme.args([*argv, "--namespace", "owned", "--listen", "127.0.0.1:16666",
                                  "--profile", str(root / "front.json"), "--data", str(root / "data")])
                self.assertEqual(service, acme.payload(full, full.namespace)["services"]["happy"])
                with self.assertRaises(FileNotFoundError):
                    acme.verify_custody(full)
                self.assertEqual(service["command"], ["acme-renewal-outcome", "--policy", str(policy)])
                self.assertEqual(service["network_mode"], "none")
                self.assertEqual(service["pull_policy"], "never")
                self.assertTrue(service["read_only"])
                self.assertEqual(service["volumes"], [{"source": str(root), "target": str(root),
                                 "type": "bind", "read_only": True, "bind": {"create_host_path": False}}])
                self.assertNotIn("ports", service)
                for path, mode in ((root, 0o700), (marker, 0o600), (policy, 0o600)):
                    path.chmod(mode | 0o040)
                    with self.assertRaises(ValueError):
                        acme.main(argv)
                    path.chmod(mode)
                owner = 10002
                with self.assertRaises(ValueError):
                    acme.main(argv)
                owner = 10001
                marker.write_bytes(b"another-root\n")
                with self.assertRaises(ValueError):
                    acme.main(argv)
                marker.unlink()
                with self.assertRaises(FileNotFoundError):
                    acme.main(argv)
                self.assertFalse(calls)

    def test_cold_options_do_not_authorize_frontend_actions_or_partial_profiles(self):
        base = ["--image", "sha256:" + "a"*64, "--root", "/srv/acme"]
        for action in ("check", "up", "ps", "down"):
            with self.assertRaises(ValueError):
                acme.args([action, *base])
        for extras in ([], ["--policy", "/other/renew.json"],
                       ["--policy", "/srv/acme/renew.json", "--listen", "127.0.0.1:16666"]):
            with self.assertRaises(ValueError):
                acme.args(["outcome", *base, *extras])


if __name__=="__main__":
    unittest.main()
