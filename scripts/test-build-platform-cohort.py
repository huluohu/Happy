"""Exercise the parallel release dispatcher. No Engine, Go, QDK, fnpack or signing."""
from hashlib import sha256
import json
from pathlib import Path
import runpy
import subprocess
import sys
import threading
import unittest
from unittest.mock import patch


HERE = Path(__file__).resolve().parent


class Parallel(unittest.TestCase):
    def setUp(self):
        fixtures = runpy.run_path(str(HERE/"test-join-platform-cohort.py"))
        self.linux = linux = fixtures["FromLinuxBuild"]()
        self.addCleanup(linux.doCleanups)
        linux.setUp()
        self.a = a = linux.a
        self.check = linux.tool["check"]
        fixtures["Join"].received_apks(self)
        verify = self.check["verify_candidate"].__globals__
        original = verify["artifact"]
        def inspect(row, *args):
            if row["platform"] == "openwrt":
                return self.check["artifact"](row,*args)
            return original(row,*args)
        self.enterContext(patch.dict(verify,artifact=inspect))
        self.main = runpy.run_path(str(HERE/"build-platform-cohort.py"))["main"]
        self.root = linux.root
        self.packages = linux.sums.parent
        self.parents = a.output.parent
        self.out = self.parents/"assembly"
        self.args = ["--version","v1","--revision","a"*40,"--repository","example/happy",
                     "--output",str(self.out), "--openwrt",str(a.openwrt), "--apk-root",str(a.apk_root),
                     "--openwrt-pair-sha256",a.openwrt_pair_sha256,
                     "--openwrt-key",str(a.openwrt_key[0]),"--openwrt-key-sha256",a.openwrt_key_sha256]
        for name in ("qdk-deb","fnpack","dsm-stages","qnap-reviews","fnos-stage"):
            self.args.extend(["--"+name, str(self.parents/name)])
        self.cohort = json.loads(a.docker.read_bytes())
        self.cohort.pop("artifacts")
        for arch, target in (("amd64","x86_64"),("arm64","arm_64")):
            pin = self.cohort["binaries"][arch]
            self.review("dsm-"+arch, "dsm-stages/"+arch+"/review.json",
                        dict(revision="a"*40, tree="b"*40, elfArch=arch, binarySHA256=pin))
            self.review("qnap-"+arch, "qnap-reviews/"+target+"/review.json",
                        dict(revision="a"*40, tree="b"*40, qdkArch=target, files={"happy":pin}))
        self.review("fnos-lock", "fnos-stage/Happy.lock.json", dict(sourceCommit="a"*40,
                    sourceTree="b"*40, version="1.2.3", archiveSHA256=sha256(
                        (self.packages/"happy-native-v1-linux-amd64.tar.gz").read_bytes()).hexdigest(),
                    members={"app/bin/happy":{"sha256":self.cohort["binaries"]["amd64"]}}))
        self.calls = {}
        self.barrier = threading.Barrier(4, timeout=5)
        self.failure = self.mixed = None
        self.enterContext(patch.dict(self.main.__globals__, JOIN=linux.tool, ROOT=self.root,
                                     invoke=self.produce))

    def review(self, name, path, data):
        dest = self.parents/path
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(json.dumps(data))
        self.args.extend(["--"+name+"-sha256",sha256(dest.read_bytes()).hexdigest()])

    def produce(self, command):
        self.assertEqual(command[:3], [sys.executable,"-I","-B"])
        script = Path(command[3]).relative_to(self.root)
        role = {"scripts/build-docker-native.py":"docker",
                "packaging/native/qnap/build-pair.py":"qnap",
                "packaging/native/synology/build-pair.py":"dsm",
                "packaging/native/fnos/build-fpk.py":"fnos"}[str(script)]
        self.calls[role] = command
        self.barrier.wait()
        if self.failure == role:
            raise subprocess.CalledProcessError(8, command)
        if role == "docker":
            dest = self.packages/"happy-docker-v1/docker-pair.json"
            doc = json.loads(self.a.docker.read_bytes())
        elif role == "fnos":
            dest = self.packages/"happy-fnos-v1-1.2.3/fnos.json"
            doc = json.loads(self.a.fnos.read_bytes())
            doc["artifacts"][0]["path"] = str(dest.with_name("example.fpk"))
        else:
            dest = Path(command[command.index("--output")+1])/(role+"-pair.json")
            doc = dict(self.cohort, artifacts=[])
            for arch in ("amd64","arm64"):
                spk = getattr(self.a,"dsm_"+arch)[0]
                row = dict(platform=role,architecture=arch,path=str(spk),
                           sha256=sha256(spk.read_bytes()).hexdigest())
                if role == "qnap":
                    row.update(qdkFormat="native-fresh-pair-v1",path=str(dest.parent/(arch+".qpkg")))
                doc["artifacts"].append(row)
        if role == self.mixed:
            doc["source"] = "b"*40
        dest.parent.mkdir(mode=0o700)
        dest.write_text(json.dumps(doc))
        if role == "fnos":
            self.a.fnos = dest

    def test_concurrent_then_real_join(self):
        self.main(self.args)
        doc = json.loads((self.out/"candidate.json").read_bytes())
        self.assertEqual(doc["binaries"], self.cohort["binaries"])
        self.assertEqual(len(doc["artifacts"]),11)
        self.assertEqual(doc["openwrtHandoffSHA256"],self.a.openwrt_pair_sha256)
        self.assertEqual(len(set(self.linux.reads)),4)
        self.assertEqual(self.out.stat().st_mode & 0o777,0o700)
        self.assertEqual(set(self.calls), {"docker","fnos","qnap","dsm"})
        self.assertIn("--x86_64-review-sha256",self.calls["qnap"])
        self.assertIn("--arm_64-review-sha256",self.calls["qnap"])
        self.assertIn("--reviewed-stages",self.calls["dsm"])
        self.assertIn("--reviewed-stage",self.calls["fnos"])
        with self.assertRaises(SystemExit):
            self.main(self.args)
        self.assertEqual(doc,json.loads((self.out/"candidate.json").read_bytes()))

    def test_one_failed_keeps_other_results_no_draft(self):
        self.failure = "qnap"
        with self.assertRaises(SystemExit):
            self.main(self.args)
        self.assertEqual(len(self.calls),4)
        self.assertTrue((self.out/"dsm/dsm-pair.json").is_file())
        self.assertFalse((self.out/"candidate.json").exists())

    def test_mixed_output_refused_by_real_join(self):
        self.mixed = "docker"
        with self.assertRaises(SystemExit):
            self.main(self.args)
        self.assertEqual(len(self.calls),4)
        self.assertFalse((self.out/"candidate.json").exists())

    def test_missing_or_changed_approvals_and_wrong_checkout_never_launch(self):
        for flag, value in (("--revision","d"*40),("--qnap-arm64-sha256","d"*64),
                            ("--openwrt-key-sha256","d"*64),("--fnos-lock-sha256","d"*64),
                            ("--dsm-amd64-sha256",None)):
            args = self.args.copy()
            i = args.index(flag)
            args[i:i+2] = [] if value is None else [flag,value]
            with self.subTest(flag=flag), self.assertRaises(SystemExit):
                self.main(args)
            self.assertEqual(self.calls,{})
            self.assertFalse(self.out.exists())


if __name__ == "__main__":
    unittest.main()
