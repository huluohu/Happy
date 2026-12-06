#!/usr/bin/env python3
import importlib.util
import json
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

    def test_outcome_only_calls_offline_reader(self):
        a=acme.args(self.opts("outcome")+["--policy","/srv/acme/renew.json"])
        p=acme.payload(a,"b"*64)["services"]["happy"]
        self.assertEqual(p["command"],["acme-renewal-outcome","--policy","/srv/acme/renew.json"])


if __name__=="__main__":
    unittest.main()
